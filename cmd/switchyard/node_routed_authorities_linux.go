//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"log"
	"slices"
	"sync"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"switchyard/internal/adapters/etcd"
	"switchyard/internal/agent"
	"switchyard/internal/domain"
)

// routedAuthorityClient abstracts one control plane's routed-permit feed and
// plan reader so the watch loop can fail over cleanly across two sites without
// ever claiming work from two authorities at once.
type routedAuthorityClient interface {
	AuthorityID() string
	Read(ctx context.Context) (etcd.RoutedNodeCursor, error)
	Wait(ctx context.Context, after int64) error
	ReadDependencyConflict(ctx context.Context, permit domain.RoutedPlanPermit) (string, error)
	ReadRoutedPlan(ctx context.Context, request etcd.RoutedPlanRequest) (etcd.RoutedAssignment, error)
	Close()
}

type etcdRoutedAuthorityClient struct {
	config    blockAuthorityConfig
	authority *etcd.NodeBlockAuthority
	client    *clientv3.Client
	feed      *etcd.RoutedNodeFeed
	closeFn   func()
}

func (c *etcdRoutedAuthorityClient) AuthorityID() string {
	return c.config.Recovery.AuthorityID
}

func (c *etcdRoutedAuthorityClient) Read(ctx context.Context) (etcd.RoutedNodeCursor, error) {
	return c.feed.Read(ctx)
}

func (c *etcdRoutedAuthorityClient) Wait(ctx context.Context, after int64) error {
	return c.feed.Wait(ctx, after)
}

func (c *etcdRoutedAuthorityClient) ReadDependencyConflict(ctx context.Context, permit domain.RoutedPlanPermit) (string, error) {
	return c.feed.ReadDependencyConflict(ctx, permit)
}

func (c *etcdRoutedAuthorityClient) ReadRoutedPlan(ctx context.Context, request etcd.RoutedPlanRequest) (etcd.RoutedAssignment, error) {
	return c.authority.ReadRoutedPlan(ctx, c.client, c.config.Intent.Root, request)
}

func (c *etcdRoutedAuthorityClient) Close() {
	if c.closeFn != nil {
		c.closeFn()
	}
}

func openETCDRoutedAuthorityClient(ctx context.Context, config blockAuthorityConfig, scope domain.NodeRecoveryScope,
	leases domain.RoutedPlanLeases,
) (routedAuthorityClient, error) {
	authority, client, closeFn, err := openActiveNodeAuthority(ctx, config)
	if err != nil {
		return nil, err
	}
	feed, err := etcd.NewRoutedNodeFeed(authority, client, config.Intent.Root, scope, leases)
	if err != nil {
		closeFn()
		return nil, err
	}
	return &etcdRoutedAuthorityClient{config: config, authority: authority, client: client, feed: feed, closeFn: closeFn}, nil
}

// resolvedRoutedAuthorities validates and normalizes the ordered authority
// list (own site first, peer after). Single-site configs with only Authority
// behave identically to a one-entry Authorities list.
func resolvedRoutedAuthorities(config nodeRoutedWatchConfig) ([]blockAuthorityConfig, error) {
	list := config.Authorities
	if config.Authority.Intent.Root != "" {
		if len(list) > 0 && (list[0].Intent.Root != config.Authority.Intent.Root ||
			list[0].Recovery.AuthorityID != config.Authority.Recovery.AuthorityID) {
			return nil, errors.New("invalid routed watch authority list")
		}
		if len(list) == 0 {
			list = []blockAuthorityConfig{config.Authority}
		}
	}
	if len(list) == 0 || len(list) > 4 {
		return nil, errors.New("invalid routed watch authority list")
	}
	seen := make(map[string]bool, len(list))
	ids := make([]string, 0, len(list))
	for _, entry := range list {
		id := entry.Recovery.AuthorityID
		if entry.Intent.Root == "" || id == "" || seen[id] {
			return nil, errors.New("invalid routed watch authority list")
		}
		seen[id] = true
		ids = append(ids, id)
	}
	if len(config.Receipt.AuthorityIDs) > 0 && !slices.Equal(config.Receipt.AuthorityIDs, ids) {
		return nil, errors.New("routed watch authorities do not match receipt authorityIds")
	}
	return list, nil
}

// routedAuthorityUnreachable distinguishes transport/availability failures from
// explicit authorization or permit rejections. Rejections must never trigger
// failover to another control plane.
func routedAuthorityUnreachable(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, etcd.ErrRoutedPermit) {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, etcd.ErrRoutedWatchClosed) {
		return true
	}
	switch status.Code(err) {
	case codes.PermissionDenied, codes.FailedPrecondition, codes.InvalidArgument, codes.NotFound, codes.Unauthenticated, codes.Canceled:
		return false
	case codes.Unavailable, codes.DeadlineExceeded:
		return true
	}
	return true
}

// routedAuthorityPool keeps one active routed-permit authority at a time,
// failing over to the next configured site when the active one stays
// unreachable for failoverAfter and probing preferred sites in order using
// read-only snapshots.
type routedAuthorityPool struct {
	authorityIDs  []string
	open          func(ctx context.Context, index int) (routedAuthorityClient, error)
	failoverAfter time.Duration
	probeEvery    time.Duration
	now           func() time.Time
	registry      *agent.AuthorityRegistry
	onSwitch      func(from, to, reason string)

	mu          sync.Mutex
	clients     []routedAuthorityClient
	active      int
	failingFrom time.Time
	lastProbe   time.Time
}

func newRoutedAuthorityPool(authorityIDs []string, failoverAfter, probeEvery time.Duration,
	open func(ctx context.Context, index int) (routedAuthorityClient, error),
) *routedAuthorityPool {
	if failoverAfter <= 0 {
		failoverAfter = defaultControlFailoverAfter
	}
	if probeEvery <= 0 {
		probeEvery = defaultControlProbeInterval
	}
	p := &routedAuthorityPool{
		authorityIDs:  slices.Clone(authorityIDs),
		open:          open,
		failoverAfter: failoverAfter,
		probeEvery:    probeEvery,
		now:           time.Now,
		clients:       make([]routedAuthorityClient, len(authorityIDs)),
	}
	p.onSwitch = func(from, to, reason string) {
		log.Printf("routed watch authority switched from %s to %s (%s)", from, to, reason)
	}
	return p
}

func (p *routedAuthorityPool) setRegistry(registry *agent.AuthorityRegistry) {
	p.mu.Lock()
	p.registry = registry
	p.mu.Unlock()
}

func (p *routedAuthorityPool) setOnSwitch(observer func(from, to, reason string)) {
	p.mu.Lock()
	p.onSwitch = observer
	p.mu.Unlock()
}

func (p *routedAuthorityPool) Trusts(authorityID string) bool {
	return authorityID != "" && slices.Contains(p.authorityIDs, authorityID)
}

func (p *routedAuthorityPool) ActiveAuthorityID() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.authorityIDs[p.active]
}

// Open connects to the first reachable authority in preference order so the
// node can still boot when its own site's control plane is unavailable.
func (p *routedAuthorityPool) Open(ctx context.Context) error {
	var failures error
	for index := range p.authorityIDs {
		client, err := p.open(ctx, index)
		if err != nil {
			failures = errors.Join(failures, err)
			continue
		}
		if client.AuthorityID() != p.authorityIDs[index] {
			client.Close()
			return errors.New("routed watch authority identity mismatch")
		}
		var from, to string
		p.mu.Lock()
		p.clients[index] = client
		if index != p.active {
			from = p.authorityIDs[p.active]
			p.active = index
			to = p.authorityIDs[index]
		}
		p.failingFrom = time.Time{}
		p.mu.Unlock()
		if to != "" {
			p.notify(from, to, "preferred routed authority unavailable at startup")
		} else if p.registry != nil {
			if err := p.registry.SetActive(p.authorityIDs[index]); err != nil {
				log.Printf("node authority registry: %v", err)
			}
		}
		return nil
	}
	return failures
}

func (p *routedAuthorityPool) ensureClient(ctx context.Context, index int) (routedAuthorityClient, error) {
	p.mu.Lock()
	client := p.clients[index]
	p.mu.Unlock()
	if client != nil {
		return client, nil
	}
	opened, err := p.open(ctx, index)
	if err != nil {
		return nil, err
	}
	if opened.AuthorityID() != p.authorityIDs[index] {
		opened.Close()
		return nil, errors.New("routed watch authority identity mismatch")
	}
	p.mu.Lock()
	if p.clients[index] != nil {
		existing := p.clients[index]
		p.mu.Unlock()
		opened.Close()
		return existing, nil
	}
	p.clients[index] = opened
	p.mu.Unlock()
	return opened, nil
}

func (p *routedAuthorityPool) notify(from, to, reason string) {
	p.mu.Lock()
	registry := p.registry
	observer := p.onSwitch
	p.mu.Unlock()
	if registry != nil {
		if err := registry.SetActive(to); err != nil {
			log.Printf("node authority registry: %v", err)
		}
	}
	if observer != nil {
		observer(from, to, reason)
	}
}

func (p *routedAuthorityPool) observe(index int, err error) (switched bool) {
	if len(p.authorityIDs) < 2 {
		return false
	}
	var from, to string
	p.mu.Lock()
	if index == p.active {
		switch {
		case err == nil || !routedAuthorityUnreachable(err):
			p.failingFrom = time.Time{}
		case p.failingFrom.IsZero():
			p.failingFrom = p.now()
		case p.now().Sub(p.failingFrom) >= p.failoverAfter:
			from = p.authorityIDs[p.active]
			p.active = (p.active + 1) % len(p.authorityIDs)
			p.failingFrom = time.Time{}
			to = p.authorityIDs[p.active]
		}
	}
	p.mu.Unlock()
	if to != "" {
		p.notify(from, to, "routed authority unreachable for "+p.failoverAfter.String())
		return true
	}
	return false
}

func (p *routedAuthorityPool) Read(ctx context.Context) (cursor etcd.RoutedNodeCursor, authorityID string, switched bool, err error) {
	p.mu.Lock()
	index := p.active
	authorityID = p.authorityIDs[index]
	p.mu.Unlock()
	client, err := p.ensureClient(ctx, index)
	if err != nil {
		return etcd.RoutedNodeCursor{}, authorityID, p.observe(index, err), err
	}
	cursor, err = client.Read(ctx)
	switched = p.observe(index, err)
	return cursor, authorityID, switched, err
}

func (p *routedAuthorityPool) Wait(ctx context.Context, after int64) (switched bool, err error) {
	p.mu.Lock()
	index := p.active
	p.mu.Unlock()
	client, err := p.ensureClient(ctx, index)
	if err != nil {
		return p.observe(index, err), err
	}
	err = client.Wait(ctx, after)
	if err != nil && ctx.Err() != nil {
		return false, err
	}
	return p.observe(index, err), err
}

func (p *routedAuthorityPool) ReadDependencyConflict(ctx context.Context, permit domain.RoutedPlanPermit) (string, error) {
	p.mu.Lock()
	index := p.active
	p.mu.Unlock()
	client, err := p.ensureClient(ctx, index)
	if err != nil {
		p.observe(index, err)
		return "", err
	}
	conflict, err := client.ReadDependencyConflict(ctx, permit)
	p.observe(index, err)
	return conflict, err
}

func (p *routedAuthorityPool) ReadRoutedPlan(ctx context.Context, request etcd.RoutedPlanRequest) (etcd.RoutedAssignment, string, error) {
	p.mu.Lock()
	index := p.active
	authorityID := p.authorityIDs[index]
	p.mu.Unlock()
	client, err := p.ensureClient(ctx, index)
	if err != nil {
		p.observe(index, err)
		return etcd.RoutedAssignment{}, authorityID, err
	}
	assignment, err := client.ReadRoutedPlan(ctx, request)
	p.observe(index, err)
	return assignment, authorityID, err
}

// ProbePreferred checks higher-preference authorities with a read-only
// snapshot when running on a fallback site. It never mutates state or claims
// work from two sites.
func (p *routedAuthorityPool) ProbePreferred(ctx context.Context) bool {
	if len(p.authorityIDs) < 2 {
		return false
	}
	p.mu.Lock()
	active := p.active
	now := p.now()
	if active == 0 || !p.lastProbe.IsZero() && now.Sub(p.lastProbe) < p.probeEvery {
		p.mu.Unlock()
		return false
	}
	p.lastProbe = now
	p.mu.Unlock()
	for index := range active {
		probe, cancel := context.WithTimeout(ctx, controlProbeTimeout)
		client, err := p.ensureClient(probe, index)
		if err == nil {
			_, err = client.Read(probe)
		}
		cancel()
		if err != nil {
			continue
		}
		var from, to string
		p.mu.Lock()
		if p.active > index {
			from = p.authorityIDs[p.active]
			p.active, p.failingFrom = index, time.Time{}
			to = p.authorityIDs[index]
		}
		p.mu.Unlock()
		if to != "" {
			p.notify(from, to, "preferred routed authority reachable again")
			return true
		}
		return false
	}
	return false
}

// readSigningKey retrieves the node signing key from whichever authority is
// currently active at startup.
func (p *routedAuthorityPool) readSigningKey(ctx context.Context, scope domain.NodeRecoveryScope, path string) (ed25519.PrivateKey, error) {
	p.mu.Lock()
	client := p.clients[p.active]
	p.mu.Unlock()
	typed, ok := client.(*etcdRoutedAuthorityClient)
	if !ok || typed == nil {
		return nil, errors.New("active routed authority is unavailable")
	}
	return readRoutedSigningKey(ctx, typed.authority, scope, path)
}

func (p *routedAuthorityPool) Close() {
	p.mu.Lock()
	clients := p.clients
	p.clients = make([]routedAuthorityClient, len(clients))
	p.mu.Unlock()
	for _, client := range clients {
		if client != nil {
			client.Close()
		}
	}
}
