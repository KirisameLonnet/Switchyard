// Package siteconflict is the console's view of, and decision path for,
// intent that was changed concurrently at the two sites. It never changes
// replication semantics: a decision is the replicator's own Resolve, called
// once per conflicted key, authorized and audited like any other intent write.
package siteconflict

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/sitereplication"
)

var (
	// ErrDisabled reports a deployment without site replication.
	ErrDisabled = errors.New("site replication is not enabled")
	// ErrNotFound reports a group without an open conflict.
	ErrNotFound = errors.New("no open conflict for the group")
	// ErrConflictChanged reports that the conflict changed after it was shown.
	ErrConflictChanged = errors.New("the conflict changed; reload before deciding")
	// ErrNotRewritable reports a rewrite the console refuses.
	ErrNotRewritable = errors.New("the key cannot be rewritten from the console")
	// ErrAuditUnavailable reports a decision that was applied but could not be
	// recorded. The decision stands; the caller must tell the operator.
	ErrAuditUnavailable = errors.New("the decision was applied but its audit record could not be written")
)

// Replication is the replicator as the console uses it.
type Replication interface {
	Conflicts(context.Context) ([]sitereplication.Conflict, error)
	Resolve(context.Context, sitereplication.Resolution) error
	Status() sitereplication.Status
}

// Authorizer is the same commit authorization every console write uses.
type Authorizer interface {
	AuthorizeCommit(ctx context.Context, actorID, tenantID, resourceID string) (controller.CommitAuthorization, error)
}

// Auditor stores the audit record of a decision.
type Auditor interface {
	RecordConflictResolution(context.Context, domain.AuditEvent) error
}

// Config assembles a Manager. A nil Replication means the deployment has no
// site replication and every call reports ErrDisabled.
type Config struct {
	Replication Replication
	Authorizer  Authorizer
	Auditor     Auditor
	Events      *EventLog
	// Root is the intent etcd root the conflict keys are under.
	Root  string
	Clock func() time.Time
}

// Manager implements listing, detail and decisions.
type Manager struct {
	cfg Config
}

// NewManager validates the configuration.
func NewManager(cfg Config) (*Manager, error) {
	if cfg.Replication != nil && (cfg.Authorizer == nil || cfg.Auditor == nil) {
		return nil, errors.New("site conflict management requires an authorizer and an auditor")
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	cfg.Root = strings.TrimSuffix(cfg.Root, "/")
	return &Manager{cfg: cfg}, nil
}

// Enabled reports whether site replication is configured.
func (m *Manager) Enabled() bool { return m != nil && m.cfg.Replication != nil }

// Side is one version of a conflicted key as shown.
type Side struct {
	Origin    string
	VV        map[string]uint64
	Deleted   bool
	Digest    string
	SizeBytes uint64
	Content   string
	Redacted  bool
	Truncated bool
}

// Key is one conflicted key.
type Key struct {
	Key        string // relative to the intent root
	Role       string
	DetectedAt time.Time
	Local      Side
	Remote     Side
	Rewritable bool

	token  string
	json   bool
	remote sitereplication.VersionVector
	full   string
}

// Group gathers the conflicted keys of one resource.
type Group struct {
	ID         string
	TenantID   string
	Kind       string
	ResourceID string
	RemoteSite string
	DetectedAt time.Time
	Version    string
	Keys       []Key
	KeyCount   int
	// authz is the resource the commit authorization is evaluated on.
	authz string
}

type position struct {
	group    string
	tenant   string
	resource string
	kind     string
	role     string
	relative string
}

func decodeComponent(s string) (string, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(raw) == 0 {
		return "", false
	}
	return string(raw), true
}

// locate places a key. ok is false for a key that cannot be tied to a tenant,
// which is then never shown or decided from the console.
func (m *Manager) locate(key string) (position, bool) {
	prefix := m.cfg.Root + "/"
	if !strings.HasPrefix(key, prefix) {
		return position{}, false
	}
	rel := strings.TrimPrefix(key, prefix)
	parts := strings.Split(rel, "/")
	if len(parts) < 3 || parts[0] != "tenants" {
		return position{}, false
	}
	tenant, ok := decodeComponent(parts[1])
	if !ok {
		return position{}, false
	}
	if len(parts) >= 5 && parts[2] == "resources" {
		resource, ok := decodeComponent(parts[3])
		if !ok {
			return position{}, false
		}
		role := "other"
		rest := strings.Join(parts[4:], "/")
		switch {
		case rest == "current":
			role = "current"
		case rest == "identity":
			role = "identity"
		case strings.HasPrefix(rest, "versions/"):
			role = "version"
		case strings.HasPrefix(rest, "work-index/"):
			role = "work-index"
		}
		return position{group: strings.Join(parts[:4], "/"), tenant: tenant, resource: resource, kind: "resource", role: role, relative: rel}, true
	}
	return position{group: rel, tenant: tenant, kind: "key", role: "other", relative: rel}, true
}

func vvLine(vv sitereplication.VersionVector) string {
	sites := make([]string, 0, len(vv))
	for site := range vv {
		sites = append(sites, site)
	}
	sort.Strings(sites)
	var b strings.Builder
	for _, site := range sites {
		b.WriteString(site + "=" + strconv.FormatUint(vv[site], 10) + ",")
	}
	return b.String()
}

func versionLine(v sitereplication.Version) string {
	return v.Origin + "|" + vvLine(v.VV) + "|" + sitereplication.Digest(v.Value, v.Tombstone)
}

func keyToken(c sitereplication.Conflict) string {
	sum := sha256.Sum256([]byte(c.Key + "\n" + versionLine(c.Local) + "\n" + versionLine(c.Remote) + "\n" + c.RemoteSite))
	return hex.EncodeToString(sum[:])
}

func side(v sitereplication.Version) Side {
	view := Redact(v.Value)
	if v.Tombstone {
		view = Redacted{}
	}
	vv := make(map[string]uint64, len(v.VV))
	for site, n := range v.VV {
		vv[site] = n
	}
	return Side{Origin: v.Origin, VV: vv, Deleted: v.Tombstone, Digest: sitereplication.Digest(v.Value, v.Tombstone),
		SizeBytes: uint64(len(v.Value)), Content: view.Content, Redacted: view.Redacted, Truncated: view.Truncated}
}

// groups folds the open conflicts into resource groups, ordered by group ID.
// Conflicts that cannot be placed under a tenant are returned separately.
func (m *Manager) groups(conflicts []sitereplication.Conflict, detail bool) (out []Group, unplaced int) {
	byID := map[string]*Group{}
	for _, c := range conflicts {
		pos, ok := m.locate(c.Key)
		if !ok {
			unplaced++
			continue
		}
		g := byID[pos.group]
		if g == nil {
			g = &Group{ID: pos.group, TenantID: pos.tenant, Kind: pos.kind, ResourceID: pos.resource, RemoteSite: c.RemoteSite, authz: pos.resource}
			if g.authz == "" {
				g.authz = pos.tenant
			}
			byID[pos.group] = g
		}
		detected := time.UnixMilli(c.DetectedAtMS).UTC()
		if g.DetectedAt.IsZero() || detected.Before(g.DetectedAt) {
			g.DetectedAt = detected
		}
		g.KeyCount++
		key := Key{Key: pos.relative, Role: pos.role, DetectedAt: detected, token: keyToken(c), remote: c.Remote.VV, full: c.Key,
			json: json.Valid(c.Local.Value) || json.Valid(c.Remote.Value)}
		if detail {
			key.Local, key.Remote = side(c.Local), side(c.Remote)
		}
		g.Keys = append(g.Keys, key)
	}
	for _, g := range byID {
		sort.Slice(g.Keys, func(i, j int) bool { return g.Keys[i].Key < g.Keys[j].Key })
		h := sha256.New()
		for i := range g.Keys {
			g.Keys[i].Rewritable = g.KeyCount == 1 || g.Keys[i].Role == "current"
			h.Write([]byte(g.Keys[i].token + "\n"))
		}
		g.Version = hex.EncodeToString(h.Sum(nil))
		if !detail {
			g.Keys = nil
		}
		out = append(out, *g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, unplaced
}

// authorize is the single write path check: the commit grant for the exact
// resource and the fence use it was issued under.
func (m *Manager) authorize(ctx context.Context, actor string, g Group) error {
	grant, err := m.cfg.Authorizer.AuthorizeCommit(ctx, actor, g.TenantID, g.authz)
	if err != nil {
		return err
	}
	use := domain.AuthUseRequest{TenantID: g.TenantID, ResourceID: g.authz, ActorID: actor, Operation: controller.CommitIntentOperation}
	if _, err := controller.AuthorizeFenceUse(grant.Fence, grant.Epoch, use, grant.Decision); err != nil {
		return controller.ErrAuthorizationUnknown
	}
	return nil
}

// List returns one page of the groups of a tenant the actor may decide on.
func (m *Manager) List(ctx context.Context, actor, tenant, after string, size int) (page []Group, next string, hidden int, err error) {
	if !m.Enabled() {
		return nil, "", 0, ErrDisabled
	}
	conflicts, err := m.cfg.Replication.Conflicts(ctx)
	if err != nil {
		return nil, "", 0, err
	}
	all, _ := m.groups(conflicts, false)
	for _, g := range all {
		if g.TenantID != tenant {
			continue
		}
		if aerr := m.authorize(ctx, actor, g); aerr != nil {
			if errors.Is(aerr, controller.ErrForbidden) {
				hidden++
				continue
			}
			return nil, "", 0, aerr
		}
		if after != "" && g.ID <= after {
			continue
		}
		if len(page) == size {
			return page, page[len(page)-1].ID, hidden, nil
		}
		page = append(page, g)
	}
	return page, "", hidden, nil
}

func (m *Manager) find(ctx context.Context, tenant, id string) (Group, error) {
	conflicts, err := m.cfg.Replication.Conflicts(ctx)
	if err != nil {
		return Group{}, err
	}
	all, _ := m.groups(conflicts, true)
	for _, g := range all {
		if g.ID == id && g.TenantID == tenant {
			return g, nil
		}
	}
	return Group{}, ErrNotFound
}

// Get returns one group with its keys and both sides of each.
func (m *Manager) Get(ctx context.Context, actor, tenant, id string) (Group, error) {
	if !m.Enabled() {
		return Group{}, ErrDisabled
	}
	g, err := m.find(ctx, tenant, id)
	if err != nil {
		return Group{}, err
	}
	if err := m.authorize(ctx, actor, g); err != nil {
		return Group{}, err
	}
	return g, nil
}

// Choice is the operator's decision.
type Choice string

const (
	KeepLocal   Choice = "keep-local"
	AdoptRemote Choice = "adopt-remote"
	Rewrite     Choice = "rewrite"
)

// Decision is one request to settle a group.
type Decision struct {
	TenantID        string
	GroupID         string
	Choice          Choice
	ExpectedVersion string
	RewriteKey      string
	RewriteContent  []byte
	RequestID       string
}

// Outcome reports what a decision settled.
type Outcome struct {
	GroupID      string
	Resolved     int
	Remaining    int
	AuditEventID string
}

func (m *Manager) audit(ctx context.Context, actor string, g Group, d Decision, requestID, fault string) (domain.AuditEvent, error) {
	resource := g.ResourceID
	if resource == "" {
		resource = g.TenantID
	}
	digest := sha256.Sum256([]byte(strings.Join([]string{g.TenantID, g.ID, string(d.Choice), d.ExpectedVersion, d.RewriteKey,
		sitereplication.Digest(d.RewriteContent, false)}, "\n")))
	hexDigest := hex.EncodeToString(digest[:])
	candidate := d.ExpectedVersion
	if len(candidate) != 64 {
		candidate = hexDigest
	}
	event := domain.AuditEvent{TenantID: g.TenantID, ResourceID: resource, ActorID: actor, RequestID: requestID,
		RequestDigest: hexDigest, CandidateDigest: candidate, Mutation: domain.AuditConflictResolution,
		Resolution: string(d.Choice), Result: domain.AuditCommitted, OccurredAt: m.cfg.Clock().UTC().Format(time.RFC3339Nano)}
	if fault != "" {
		event.Result = domain.AuditRejected
		event.Fault = &domain.AuditFault{Code: fault}
		event.ID = domain.AuditAttemptID(event)
	} else {
		event.ID = domain.AuditOperationID(event)
	}
	if !event.Valid() {
		return event, controller.ErrInvalidRequest
	}
	if err := m.cfg.Auditor.RecordConflictResolution(ctx, event); err != nil {
		return event, errors.Join(ErrAuditUnavailable, err)
	}
	return event, nil
}

// Resolve settles a group. Keep-local and adopt-remote apply the same side to
// every conflicted key of the group; rewrite replaces one key.
func (m *Manager) Resolve(ctx context.Context, actor string, d Decision) (Outcome, error) {
	if !m.Enabled() {
		return Outcome{}, ErrDisabled
	}
	if d.Choice != KeepLocal && d.Choice != AdoptRemote && d.Choice != Rewrite || len(d.ExpectedVersion) != 64 {
		return Outcome{}, controller.ErrInvalidRequest
	}
	requestID := d.RequestID
	if requestID == "" {
		requestID = "console-" + strconv.FormatInt(m.cfg.Clock().UnixNano(), 10)
	}
	if d.Choice == Rewrite && (d.RewriteKey == "" || len(d.RewriteContent) == 0) || !strings.HasPrefix(d.GroupID, "tenants/") {
		return Outcome{}, controller.ErrInvalidRequest
	}
	g, err := m.find(ctx, d.TenantID, d.GroupID)
	if err != nil {
		// A group that is gone is reported without touching the audit trail of
		// a resource the caller may not see.
		return Outcome{}, err
	}
	if err := m.authorize(ctx, actor, g); err != nil {
		if errors.Is(err, controller.ErrForbidden) {
			_, _ = m.audit(ctx, actor, g, d, requestID, "permission-denied")
		}
		return Outcome{}, err
	}
	if g.Version != d.ExpectedVersion {
		if _, aerr := m.audit(ctx, actor, g, d, requestID, "conflict-changed"); aerr != nil {
			return Outcome{}, aerr
		}
		return Outcome{}, ErrConflictChanged
	}
	keys := append([]Key(nil), g.Keys...)
	var content []byte
	if d.Choice == Rewrite {
		keys, content, err = m.rewriteTarget(g, d)
		if err != nil {
			if _, aerr := m.audit(ctx, actor, g, d, requestID, "rewrite-refused"); aerr != nil {
				return Outcome{}, aerr
			}
			return Outcome{}, err
		}
	}
	// The resource's current pointer is decided last so that a reader at either
	// site never follows it into a version that is still undecided.
	sort.SliceStable(keys, func(i, j int) bool { return keys[i].Role != "current" && keys[j].Role == "current" })
	resolved := 0
	for _, k := range keys {
		resolution := sitereplication.Resolution{Key: k.full, ExpectRemote: k.remote}
		switch d.Choice {
		case KeepLocal:
			resolution.Choice = sitereplication.KeepLocal
		case AdoptRemote:
			resolution.Choice = sitereplication.TakeRemote
		case Rewrite:
			resolution.Choice, resolution.Value = sitereplication.Custom, content
		}
		if err := m.cfg.Replication.Resolve(ctx, resolution); err != nil {
			fault := "resolve-failed"
			if errors.Is(err, sitereplication.ErrConflictChanged) || errors.Is(err, sitereplication.ErrNoConflict) {
				fault = "conflict-changed"
				err = ErrConflictChanged
			}
			if resolved > 0 {
				fault = "partial-resolution"
			}
			if _, aerr := m.audit(ctx, actor, g, d, requestID, fault); aerr != nil {
				return Outcome{GroupID: g.ID, Resolved: resolved}, errors.Join(err, aerr)
			}
			return Outcome{GroupID: g.ID, Resolved: resolved, Remaining: g.KeyCount - resolved}, err
		}
		resolved++
	}
	event, err := m.audit(ctx, actor, g, d, requestID, "")
	if err != nil {
		return Outcome{GroupID: g.ID, Resolved: resolved, Remaining: g.KeyCount - resolved}, err
	}
	return Outcome{GroupID: g.ID, Resolved: resolved, Remaining: g.KeyCount - resolved, AuditEventID: event.ID}, nil
}

// rewriteTarget applies the rewrite rules: one key, either the only conflicted
// key of its group or the resource's current content, with content that holds
// no credential and was never cut or redacted on either side.
func (m *Manager) rewriteTarget(g Group, d Decision) ([]Key, []byte, error) {
	var target *Key
	for i := range g.Keys {
		if g.Keys[i].Key == d.RewriteKey {
			target = &g.Keys[i]
		}
	}
	if target == nil || !target.Rewritable {
		return nil, nil, ErrNotRewritable
	}
	for _, s := range []Side{target.Local, target.Remote} {
		if s.Redacted || s.Truncated {
			return nil, nil, fmt.Errorf("%w: its content holds credentials or is too large to show", ErrNotRewritable)
		}
	}
	if len(d.RewriteContent) > 1<<20 || carriesCredentials(d.RewriteContent) {
		return nil, nil, fmt.Errorf("%w: the new content carries credentials or is too large", ErrNotRewritable)
	}
	content := d.RewriteContent
	if json.Valid(content) {
		var compact bytes.Buffer
		if err := json.Compact(&compact, content); err != nil {
			return nil, nil, ErrNotRewritable
		}
		content = compact.Bytes()
	} else if target.json {
		return nil, nil, fmt.Errorf("%w: the new content must be JSON like the existing versions", ErrNotRewritable)
	}
	return []Key{*target}, content, nil
}

// Status is the replication health shown at the top of the page.
type Status struct {
	Enabled bool
	sitereplication.Status
	OpenConflicts int
	Events        []Event
}

// Event is one replication event with its key made relative.
type Event struct {
	At     time.Time
	Kind   string
	Key    string
	Detail string
}

// Status reads the replicator's health. The open conflict count is read from
// the conflict area, not from the replicator's last check.
func (m *Manager) Status(ctx context.Context) Status {
	if !m.Enabled() {
		return Status{}
	}
	s := Status{Enabled: true, Status: m.cfg.Replication.Status()}
	s.OpenConflicts = s.Status.OpenConflicts
	if conflicts, err := m.cfg.Replication.Conflicts(ctx); err == nil {
		s.OpenConflicts = len(conflicts)
	}
	for _, e := range m.cfg.Events.Recent(20) {
		s.Events = append(s.Events, Event{At: e.At, Kind: string(e.Kind), Key: strings.TrimPrefix(e.Key, m.cfg.Root+"/"), Detail: e.Detail})
	}
	return s
}
