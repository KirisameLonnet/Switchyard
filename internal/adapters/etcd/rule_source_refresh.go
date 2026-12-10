package etcd

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

const (
	maxRuleSourceRefreshRecord = 64 << 10
	ruleSourceLeaseMinSeconds  = 3
	ruleSourceLeaseMaxSeconds  = 300
)

func ruleSourceRefreshKey(root string, scope domain.RuleSourceRefreshScope) string {
	return root + "/rule-source-refresh/" + component(scope.TenantID) + "/" + component(scope.LibraryID) + "/" + component(scope.SourceID)
}

// LookupRuleSourceRefresh reads the operational refresh record. A missing
// record returns zero and revision 0; it never invents state. This is
// control-plane bookkeeping, not intent authority.
func (s *Store) LookupRuleSourceRefresh(ctx context.Context, scope domain.RuleSourceRefreshScope) (domain.RuleSourceRefreshRecord, int64, error) {
	var empty domain.RuleSourceRefreshRecord
	if s == nil || s.client == nil || ctx == nil || !scope.Valid() {
		return empty, 0, controller.ErrInvalidRequest
	}
	key := ruleSourceRefreshKey(s.root, scope)
	reply, err := s.txn(ctx).Then(clientv3.OpGet(key)).Commit()
	if err != nil {
		return empty, 0, controller.ErrOutcomeUnknown
	}
	rows, err := transactionReads(reply.Responses, 1)
	if err != nil {
		return empty, 0, controller.ErrOutcomeUnknown
	}
	if rows[0] == nil {
		return domain.RuleSourceRefreshRecord{SchemaVersion: domain.RuleSourceRefreshSchema, Scope: scope}, 0, nil
	}
	record, err := decodeRuleSourceRefresh(rows[0], scope)
	if err != nil {
		return empty, 0, err
	}
	return record, rows[0].ModRevision, nil
}

// SaveRuleSourceRefresh replaces one record only when the caller observed the
// same revision. A zero revision creates the record.
func (s *Store) SaveRuleSourceRefresh(ctx context.Context, record domain.RuleSourceRefreshRecord, expectedRevision int64) error {
	if s == nil || s.client == nil || ctx == nil || expectedRevision < 0 || !record.Valid() {
		return controller.ErrInvalidRequest
	}
	raw, err := json.Marshal(record)
	if err != nil || len(raw) > maxRuleSourceRefreshRecord {
		return controller.ErrInvalidRequest
	}
	key := ruleSourceRefreshKey(s.root, record.Scope)
	condition := clientv3.Compare(clientv3.Version(key), "=", 0)
	if expectedRevision != 0 {
		condition = clientv3.Compare(clientv3.ModRevision(key), "=", expectedRevision)
	}
	reply, err := s.txn(ctx).If(condition).Then(clientv3.OpPut(key, string(raw))).Commit()
	if err != nil {
		return controller.ErrOutcomeUnknown
	}
	if !reply.Succeeded {
		return domain.ErrRuleSourceRefreshConflict
	}
	return nil
}

func decodeRuleSourceRefresh(row *mvccpb.KeyValue, scope domain.RuleSourceRefreshScope) (domain.RuleSourceRefreshRecord, error) {
	var record domain.RuleSourceRefreshRecord
	if !durableAuthRecord(row, maxRuleSourceRefreshRecord) || json.Unmarshal(row.Value, &record) != nil ||
		record.Scope != scope || !record.Valid() {
		return domain.RuleSourceRefreshRecord{}, controller.ErrOutcomeUnknown
	}
	canonical, err := json.Marshal(record)
	if err != nil || string(canonical) != string(row.Value) {
		return domain.RuleSourceRefreshRecord{}, controller.ErrOutcomeUnknown
	}
	return record, nil
}

// RuleSourceRegistration reads the current object-library source registration
// for the internal refresh coordinator. It performs no actor authorization;
// callers must already hold the control writer.
func (s *Store) RuleSourceRegistration(ctx context.Context, tenant, library string) (domain.ObjectLibrarySourcesRegistration, error) {
	var empty domain.ObjectLibrarySourcesRegistration
	if s == nil || s.client == nil || ctx == nil || !(domain.ObjectLibraryScope{TenantID: tenant, LibraryID: library}).Valid() {
		return empty, controller.ErrInvalidRequest
	}
	keys := keysFor(s.root, controller.AtomicCommit{TenantID: tenant, ResourceID: domain.ObjectLibraryResourceID(tenant, library)}, 0, "")
	reply, err := s.txn(ctx).Then(clientv3.OpGet(objectLibrarySourcesKey(keys))).Commit()
	if err != nil {
		return empty, controller.ErrOutcomeUnknown
	}
	rows, err := transactionReads(reply.Responses, 1)
	if err != nil {
		return empty, controller.ErrOutcomeUnknown
	}
	if rows[0] == nil {
		return empty, controller.ErrIntentNotFound
	}
	registration, err := decodeObjectLibrarySources(rows[0], tenant, library)
	if err != nil {
		return empty, err
	}
	return registration, nil
}

// PublishRuleSourceVersion replaces exactly one registered source in the next
// immutable object-library source generation. The source must already exist;
// this never introduces a source the operator did not register explicitly.
func (s *Store) PublishRuleSourceVersion(ctx context.Context, tenant, library string, next domain.IPRuleSourceVersion, expectedGeneration uint64) (uint64, error) {
	if s == nil || s.writer == nil || ctx == nil || expectedGeneration == 0 || next.SourceID == "" {
		return 0, controller.ErrInvalidRequest
	}
	registration, err := s.RuleSourceRegistration(ctx, tenant, library)
	if err != nil {
		return 0, err
	}
	if registration.Generation != expectedGeneration {
		return 0, domain.ErrRuleSourceRefreshConflict
	}
	index := slices.IndexFunc(registration.Sources.Sources, func(source domain.IPRuleSourceVersion) bool {
		return source.SourceID == next.SourceID
	})
	if index < 0 {
		return 0, controller.ErrIntentNotFound
	}
	next.GroupID = registration.Sources.Sources[index].GroupID
	sources := slices.Clone(registration.Sources.Sources)
	sources[index] = next
	snapshot := domain.IPRuleSourceSnapshot{SchemaVersion: compiler.IPRuleSourcesCompileSchema, TenantID: tenant, Sources: sources}
	if !compiler.VerifyIPRuleSourceSnapshot(tenant, snapshot) {
		return 0, controller.ErrInvalidRequest
	}
	updated := domain.ObjectLibrarySourcesRegistration{
		SchemaVersion: domain.ObjectLibrarySourcesVersion, TenantID: tenant, LibraryID: library,
		Generation: registration.Generation + 1, Sources: snapshot,
	}
	raw, err := json.Marshal(updated)
	if err != nil {
		return 0, controller.ErrInvalidRequest
	}
	if err := s.RegisterObjectLibrarySources(ctx, raw); err != nil {
		if errors.Is(err, ErrObjectLibrarySourcesConflict) {
			return 0, domain.ErrRuleSourceRefreshConflict
		}
		return 0, err
	}
	return updated.Generation, nil
}

// RuleSourceRefreshLease is one replica's candidate leadership over the
// periodic fetch loop. The lease key disappears when the holder stops
// renewing, letting a healthy replica take over without another election
// service.
type RuleSourceRefreshLease struct {
	client *clientv3.Client
	key    string
	holder string
	ttl    int64
	id     clientv3.LeaseID
}

// NewRuleSourceRefreshLease validates the holder identity and lease lifetime.
func (s *Store) NewRuleSourceRefreshLease(holder string, ttl time.Duration) (*RuleSourceRefreshLease, error) {
	seconds := int64(ttl / time.Second)
	if s == nil || s.client == nil || holder == "" || len(holder) > 1024 || seconds < ruleSourceLeaseMinSeconds || seconds > ruleSourceLeaseMaxSeconds {
		return nil, controller.ErrInvalidRequest
	}
	return &RuleSourceRefreshLease{client: s.client, key: s.root + "/rule-source-refresh/lease", holder: holder, ttl: seconds}, nil
}

// TryLead renews an existing lease or creates the single lease key. A
// non-leader observes the key and returns false without fetching.
func (l *RuleSourceRefreshLease) TryLead(ctx context.Context) (bool, error) {
	if l == nil || l.client == nil || ctx == nil {
		return false, controller.ErrInvalidRequest
	}
	if l.id != 0 {
		if _, err := l.client.KeepAliveOnce(ctx, l.id); err == nil {
			return true, nil
		}
		l.id = 0
	}
	// A follower must not even request a lease: a read tells it whether the
	// key is free, keeping non-leaders to one inexpensive read per poll.
	observed, err := l.client.Get(ctx, l.key)
	if err != nil {
		return false, controller.ErrOutcomeUnknown
	}
	if len(observed.Kvs) != 0 {
		if string(observed.Kvs[0].Value) != l.holder || observed.Kvs[0].Lease == 0 {
			return false, nil
		}
		// The key already names this holder without a live client lease ID
		// (for example after a process restart); wait for it to expire.
		return false, nil
	}
	grant, err := l.client.Grant(ctx, l.ttl)
	if err != nil {
		return false, controller.ErrOutcomeUnknown
	}
	reply, err := l.client.Txn(ctx).
		If(clientv3.Compare(clientv3.Version(l.key), "=", 0)).
		Then(clientv3.OpPut(l.key, l.holder, clientv3.WithLease(grant.ID))).Commit()
	if err != nil {
		_, _ = l.client.Revoke(context.WithoutCancel(ctx), grant.ID)
		return false, controller.ErrOutcomeUnknown
	}
	if !reply.Succeeded {
		_, _ = l.client.Revoke(context.WithoutCancel(ctx), grant.ID)
		return false, nil
	}
	l.id = grant.ID
	return true, nil
}

// Resign releases leadership immediately so another replica can continue.
func (l *RuleSourceRefreshLease) Resign(ctx context.Context) error {
	if l == nil || l.client == nil || ctx == nil {
		return controller.ErrInvalidRequest
	}
	if l.id == 0 {
		return nil
	}
	_, err := l.client.Revoke(ctx, l.id)
	l.id = 0
	if err != nil {
		return controller.ErrOutcomeUnknown
	}
	return nil
}
