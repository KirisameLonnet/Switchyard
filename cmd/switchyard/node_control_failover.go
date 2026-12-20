package main

import (
	"context"
	"errors"
	"log"
	"slices"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/status"

	"switchyard/internal/agent"
)

const (
	defaultControlFailoverAfter = 15 * time.Second
	defaultControlProbeInterval = 10 * time.Second
	controlProbeTimeout         = 3 * time.Second
)

// controlTarget is one control plane address as a node sees it. The gRPC
// client connection is the production implementation; tests supply their own.
type controlTarget interface {
	grpc.ClientConnInterface
	Close() error
	// Reachable reports whether the target currently accepts a TLS session. It
	// never sends an application request, so probing the preferred site cannot
	// make the node claim work from two control planes at once.
	Reachable(ctx context.Context) bool
}

type grpcControlTarget struct{ *grpc.ClientConn }

func (t grpcControlTarget) Reachable(ctx context.Context) bool {
	t.Connect()
	for {
		state := t.GetState()
		if state == connectivity.Ready {
			return true
		}
		if state == connectivity.Shutdown || !t.WaitForStateChange(ctx, state) {
			return false
		}
	}
}

// nodeControlSwitch is a one-at-a-time view over an ordered list of control
// plane addresses (own site first). Calls go to the active address only. When
// it has been unreachable for failoverAfter the node moves to the next address;
// a background probe moves it back to the most preferred address that is
// reachable again. Switching never sends a call to two sites.
type nodeControlSwitch struct {
	targets       []controlTarget
	addresses     []string
	failoverAfter time.Duration
	probeEvery    time.Duration
	now           func() time.Time
	// onSwitch is called (outside the lock) on every change of active address.
	onSwitch     func(from, to, reason string)
	authorityIDs []string
	registry     *agent.AuthorityRegistry

	mu          sync.Mutex
	active      int
	failingFrom time.Time

	stop     chan struct{}
	stopOnce sync.Once
	done     sync.WaitGroup
}

func newNodeControlSwitch(addresses []string, targets []controlTarget, failoverAfter, probeEvery time.Duration) *nodeControlSwitch {
	if failoverAfter <= 0 {
		failoverAfter = defaultControlFailoverAfter
	}
	if probeEvery <= 0 {
		probeEvery = defaultControlProbeInterval
	}
	s := &nodeControlSwitch{targets: targets, addresses: addresses, failoverAfter: failoverAfter,
		probeEvery: probeEvery, now: time.Now, stop: make(chan struct{})}
	s.onSwitch = func(from, to, reason string) {
		log.Printf("node control plane switched from %s to %s (%s)", from, to, reason)
	}
	return s
}

// start runs the preferred-address probe. A single address needs none.
func (s *nodeControlSwitch) start() {
	if len(s.targets) < 2 {
		return
	}
	s.done.Add(1)
	go func() {
		defer s.done.Done()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			<-s.stop
			cancel()
		}()
		timer := time.NewTicker(s.probeEvery)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				s.probeOnce(ctx)
			}
		}
	}()
}

// SetOnSwitch replaces the observer of active address changes.
func (s *nodeControlSwitch) SetOnSwitch(observer func(from, to, reason string)) {
	s.mu.Lock()
	s.onSwitch = observer
	s.mu.Unlock()
}

// bindAuthorities ties each address to the authority its control plane serves,
// so a switch of address also switches the authority artifacts are accepted from.
func (s *nodeControlSwitch) bindAuthorities(ids []string, registry *agent.AuthorityRegistry) {
	s.mu.Lock()
	s.authorityIDs, s.registry = ids, registry
	s.mu.Unlock()
}

func (s *nodeControlSwitch) notify(from, to, reason string) {
	s.mu.Lock()
	ids, registry := s.authorityIDs, s.registry
	s.mu.Unlock()
	if registry != nil {
		if index := slices.Index(s.addresses, to); index >= 0 && index < len(ids) {
			if err := registry.SetActive(ids[index]); err != nil {
				log.Printf("node authority registry: %v", err)
			}
		}
	}
	s.mu.Lock()
	observer := s.onSwitch
	s.mu.Unlock()
	observer(from, to, reason)
}

// Active returns the address calls currently go to.
func (s *nodeControlSwitch) Active() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.addresses[s.active]
}

// SwitchToAuthority moves the active gRPC target to the address bound to
// authorityID so routed-permit failover and receipt reporting stay aligned.
// It returns true when the active target changed.
func (s *nodeControlSwitch) SwitchToAuthority(authorityID, reason string) bool {
	if s == nil || authorityID == "" {
		return false
	}
	var from, to string
	s.mu.Lock()
	index := slices.Index(s.authorityIDs, authorityID)
	if index >= 0 && index < len(s.targets) && index != s.active {
		from = s.addresses[s.active]
		s.active, s.failingFrom = index, time.Time{}
		to = s.addresses[index]
	}
	s.mu.Unlock()
	if to == "" {
		return false
	}
	s.notify(from, to, reason)
	return true
}

// SetRegistry attaches a per-authority registry directly when the receipt
// endpoint uses a single address list bound separately.
func (s *nodeControlSwitch) AuthorityRegistry() *agent.AuthorityRegistry {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.registry
}

// probeOnce moves back to the first more preferred address that is reachable.
func (s *nodeControlSwitch) probeOnce(ctx context.Context) {
	s.mu.Lock()
	active := s.active
	s.mu.Unlock()
	for index := range active {
		probe, cancel := context.WithTimeout(ctx, controlProbeTimeout)
		ok := s.targets[index].Reachable(probe)
		cancel()
		if !ok {
			continue
		}
		s.mu.Lock()
		from := s.active
		if from > index {
			s.active, s.failingFrom = index, time.Time{}
		}
		s.mu.Unlock()
		if from > index {
			s.notify(s.addresses[from], s.addresses[index], "preferred control plane reachable again")
		}
		return
	}
}

// controlUnreachable separates "this control plane cannot be reached or
// answered in time" from an application refusal, which must not move the node.
func controlUnreachable(err error) bool {
	code := status.Code(err)
	return code == codes.Unavailable || code == codes.DeadlineExceeded
}

// observe records one call outcome against the address it went to and returns
// the switch it caused, if any.
func (s *nodeControlSwitch) observe(index int, err error) {
	var from, to string
	s.mu.Lock()
	if index == s.active {
		switch {
		case err == nil || !controlUnreachable(err):
			s.failingFrom = time.Time{}
		case s.failingFrom.IsZero():
			s.failingFrom = s.now()
		case len(s.targets) > 1 && s.now().Sub(s.failingFrom) >= s.failoverAfter:
			from = s.addresses[s.active]
			s.active = (s.active + 1) % len(s.targets)
			s.failingFrom = time.Time{}
			to = s.addresses[s.active]
		}
	}
	s.mu.Unlock()
	if to != "" {
		s.notify(from, to, "control plane unreachable for "+s.failoverAfter.String())
	}
}

func (s *nodeControlSwitch) current() (int, controlTarget) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active, s.targets[s.active]
}

func (s *nodeControlSwitch) Invoke(ctx context.Context, method string, args, reply any, options ...grpc.CallOption) error {
	index, target := s.current()
	err := target.Invoke(ctx, method, args, reply, options...)
	s.observe(index, err)
	return err
}

func (s *nodeControlSwitch) NewStream(ctx context.Context, desc *grpc.StreamDesc, method string, options ...grpc.CallOption) (grpc.ClientStream, error) {
	index, target := s.current()
	stream, err := target.NewStream(ctx, desc, method, options...)
	s.observe(index, err)
	return stream, err
}

func (s *nodeControlSwitch) Close() error {
	s.stopOnce.Do(func() { close(s.stop) })
	s.done.Wait()
	var failures error
	for _, target := range s.targets {
		failures = errors.Join(failures, target.Close())
	}
	return failures
}
