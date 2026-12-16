package etcd

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"go.etcd.io/etcd/api/v3/etcdserverpb"
	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

const maxAuditRecordBytes = 32 << 10

func auditFromHistory(a auditRecord, work workRecord, version versionRecord) domain.AuditEvent {
	return domain.AuditEvent{ID: a.WorkID, TenantID: a.TenantID, ResourceID: a.ResourceID, ActorID: a.ActorID,
		RequestID: a.RequestID, RequestDigest: a.RequestDigest, Result: domain.AuditCommitted, Revision: a.Revision, WorkID: a.WorkID,
		CandidateDigest: version.Digest, PlanHash: work.PlanHash, ArtifactDigest: work.ArtifactDigest}
}

func auditResourcePrefix(root, tenant, resource string) string {
	return root + "/tenants/" + component(tenant) + "/resources/" + component(resource) + "/audit-attempts/"
}

func auditProjectionPrefix(root string) string { return root + "/audit-projection/" }

func auditProjectionKey(root, tenant, id string) string {
	return auditProjectionPrefix(root) + component(tenant) + "/" + id
}

func (s *Store) RecordAuditAttempt(ctx context.Context, event domain.AuditEvent) error {
	if !event.Valid() || event.Result == domain.AuditCommitted {
		return controller.ErrInvalidRequest
	}
	return s.recordAuditEvent(ctx, event)
}

// RecordConflictResolution stores the audit record of an operator decision on a
// replication conflict, committed or rejected. The record is keyed by its
// event ID, so repeating the same decision is idempotent and a different one
// under the same request ID is refused.
func (s *Store) RecordConflictResolution(ctx context.Context, event domain.AuditEvent) error {
	if event.Mutation != domain.AuditConflictResolution || !event.Valid() {
		return controller.ErrInvalidRequest
	}
	return s.recordAuditEvent(ctx, event)
}

func (s *Store) recordAuditEvent(ctx context.Context, event domain.AuditEvent) error {
	if s == nil || s.client == nil || s.writer == nil {
		return ErrIndependentEpochRequired
	}
	if event.OccurredAt == "" {
		event.OccurredAt = time.Now().UTC().Format(time.RFC3339Nano)
	}
	key := auditResourcePrefix(s.root, event.TenantID, event.ResourceID) + event.ID
	projection := auditProjectionKey(s.root, event.TenantID, event.ID)
	raw, err := json.Marshal(event)
	if err != nil {
		return controller.ErrInvalidRequest
	}
	result, err := s.txn(ctx).If(clientv3.Compare(clientv3.Version(key), "=", 0), clientv3.Compare(clientv3.Version(projection), "=", 0)).
		Then(clientv3.OpPut(key, string(raw)), clientv3.OpPut(projection, string(raw))).
		Else(clientv3.OpGet(key), clientv3.OpGet(projection)).Commit()
	if err != nil {
		return controller.ErrOutcomeUnknown
	}
	if result.Succeeded {
		return nil
	}
	existing, err := transactionReads(result.Responses, 2)
	if err != nil || !immutableKV(existing[0]) || !immutableKV(existing[1]) || existing[0].CreateRevision != existing[1].CreateRevision ||
		string(existing[0].Value) != string(existing[1].Value) {
		return controller.ErrOutcomeUnknown
	}
	prior, err := readAuditResourceEvent(existing[0], auditResourcePrefix(s.root, event.TenantID, event.ResourceID), event.TenantID, event.ResourceID)
	if err != nil {
		return err
	}
	event.OccurredAt = prior.OccurredAt
	exact, err := json.Marshal(event)
	if err != nil || string(existing[0].Value) != string(exact) {
		return controller.ErrOutcomeUnknown
	}
	return nil
}

type auditListEntry struct {
	row     *mvccpb.KeyValue
	attempt bool
}

func (s *Store) ListAudit(ctx context.Context, request controller.AtomicAuditList) (controller.AuditPage, error) {
	if s == nil || s.client == nil || s.writer == nil {
		return controller.AuditPage{}, ErrIndependentEpochRequired
	}
	if request.PageSize == 0 || request.PageSize > controller.MaxAuditPageSize || request.Before < 0 || request.Before == 1 {
		return controller.AuditPage{}, controller.ErrInvalidRequest
	}
	scope := auditReadScope(request.Scope)
	keys := keysFor(s.root, scope, 0, "")
	prefix := auditResourcePrefix(s.root, scope.TenantID, scope.ResourceID)
	limit := int64(request.PageSize) + 1
	options := []clientv3.OpOption{clientv3.WithPrefix(), clientv3.WithLimit(limit)}
	if request.Before != 0 {
		options = append(options, clientv3.WithMaxCreateRev(request.Before-1))
	}
	attempts := clientv3.OpGet(prefix, append(options, clientv3.WithSort(clientv3.SortByCreateRevision, clientv3.SortDescend))...)
	versions := clientv3.OpGet(keys.history, append(options, clientv3.WithSort(clientv3.SortByKey, clientv3.SortDescend))...)
	ranges, err := s.readAuthorizedWorkRanges(ctx, scope, keys, nil, []clientv3.Op{attempts, versions, clientv3.OpGet(keys.current), clientv3.OpGet(keys.identity)})
	if err != nil {
		return controller.AuditPage{}, err
	}
	if !auditVersionsConsecutive(ranges[1], keys.history) || request.Before == 0 && !auditCurrentMatches(ranges[2], ranges[3], ranges[1], scope) {
		return controller.AuditPage{}, controller.ErrOutcomeUnknown
	}
	var entries []auditListEntry
	for i, result := range ranges[:2] {
		for _, row := range result.Kvs {
			if !immutableKV(row) || row.Lease != 0 {
				return controller.AuditPage{}, controller.ErrOutcomeUnknown
			}
			entries = append(entries, auditListEntry{row: row, attempt: i == 0})
		}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].row.CreateRevision > entries[j].row.CreateRevision })
	for i := 1; i < len(entries); i++ {
		if entries[i-1].row.CreateRevision == entries[i].row.CreateRevision {
			return controller.AuditPage{}, controller.ErrOutcomeUnknown
		}
	}
	count := min(int(request.PageSize), len(entries))
	page := controller.AuditPage{Events: make([]domain.AuditEvent, 0, count)}
	for _, entry := range entries[:count] {
		var event domain.AuditEvent
		if entry.attempt {
			event, err = readAuditResourceEvent(entry.row, prefix, scope.TenantID, scope.ResourceID)
		} else {
			event, err = s.auditFromVersion(ctx, scope, keys, entry.row)
		}
		if err != nil {
			return controller.AuditPage{}, err
		}
		page.Events = append(page.Events, event)
	}
	// Maintain an authorization point after resolving all exact history rows.
	if _, err := s.readAuthorizedWorkRanges(ctx, scope, keys, nil, nil); err != nil {
		return controller.AuditPage{}, err
	}
	if count < len(entries) {
		page.NextBefore = entries[count-1].row.CreateRevision
	}
	return page, nil
}

func auditCurrentMatches(current, identity, versions *etcdserverpb.RangeResponse, scope controller.AtomicCommit) bool {
	if len(current.Kvs) == 0 {
		return len(versions.Kvs) == 0 && len(identity.Kvs) == 0
	}
	if len(versions.Kvs) == 0 {
		return false
	}
	head := oneWorkListRow(current)
	owner := oneWorkListRow(identity)
	if !durableAuthRecord(head, 8<<10) || versions.Kvs[0] == nil || head.ModRevision != versions.Kvs[0].CreateRevision ||
		!durableAuthRecord(owner, 8<<10) || !immutableKV(owner) || head.CreateRevision != owner.CreateRevision {
		return false
	}
	record, err := readCurrent(head)
	var ownership identityRecord
	return err == nil && decode(owner.Value, &ownership) == nil && ownership.TenantID == scope.TenantID &&
		ownership.ResourceID == scope.ResourceID && validWorkID(ownership.FirstWorkID) &&
		(record.Revision == 1) == (ownership.FirstWorkID == record.WorkID) &&
		strings.HasSuffix(string(versions.Kvs[0].Key), fmt.Sprintf("/%020d", record.Revision))
}

func auditVersionsConsecutive(result *etcdserverpb.RangeResponse, prefix string) bool {
	var previous uint64
	for i, row := range result.Kvs {
		if row == nil {
			return false
		}
		suffix, scoped := strings.CutPrefix(string(row.Key), prefix)
		revision, err := strconv.ParseUint(suffix, 10, 64)
		if !scoped || err != nil || revision == 0 || suffix != fmt.Sprintf("%020d", revision) ||
			i > 0 && (previous-1 != revision || result.Kvs[i-1].CreateRevision <= row.CreateRevision) {
			return false
		}
		previous = revision
	}
	return previous == 0 || previous == 1 || result.More
}

func readAuditResourceEvent(kv *mvccpb.KeyValue, prefix, tenant, resource string) (domain.AuditEvent, error) {
	var event domain.AuditEvent
	if !durableAuthRecord(kv, maxAuditRecordBytes) || !immutableKV(kv) || decode(kv.Value, &event) != nil ||
		string(kv.Key) != prefix+event.ID || event.TenantID != tenant || event.ResourceID != resource ||
		!event.Valid() || event.WorkID != "" {
		return domain.AuditEvent{}, controller.ErrOutcomeUnknown
	}
	return event, nil
}

func auditReadScope(scope controller.AtomicAuditScope) controller.AtomicCommit {
	return controller.AtomicCommit{TenantID: scope.TenantID, ResourceID: scope.ResourceID, ActorID: "audit-query", AuthorizationFence: scope.Fence}
}

func (s *Store) GetAudit(ctx context.Context, request controller.AtomicAuditGet) (domain.AuditEvent, error) {
	if s == nil || s.client == nil || s.writer == nil {
		return domain.AuditEvent{}, ErrIndependentEpochRequired
	}
	scope := auditReadScope(request.Scope)
	keys := keysFor(s.root, scope, 0, request.EventID)
	if !strings.HasPrefix(request.EventID, "work-") {
		prefix := auditResourcePrefix(s.root, scope.TenantID, scope.ResourceID)
		rows, err := s.readAuthorizedWorkRanges(ctx, scope, keys, nil, []clientv3.Op{clientv3.OpGet(prefix + request.EventID)})
		if err != nil {
			return domain.AuditEvent{}, err
		}
		if len(rows[0].Kvs) == 0 {
			return domain.AuditEvent{}, controller.ErrAuditNotFound
		}
		return readAuditResourceEvent(oneWorkListRow(rows[0]), prefix, scope.TenantID, scope.ResourceID)
	}
	rows, err := s.readAuthorizedWorkRanges(ctx, scope, keys, nil, []clientv3.Op{clientv3.OpGet(keys.work)})
	if err != nil {
		return domain.AuditEvent{}, err
	}
	if len(rows[0].Kvs) == 0 {
		return domain.AuditEvent{}, controller.ErrAuditNotFound
	}
	kv := oneWorkListRow(rows[0])
	var work workRecord
	if !durableAuthRecord(kv, maxAuditRecordBytes) || !immutableKV(kv) || decode(kv.Value, &work) != nil ||
		work.TenantID != scope.TenantID || work.WorkID != request.EventID || work.Revision == 0 {
		return domain.AuditEvent{}, controller.ErrOutcomeUnknown
	}
	if work.ResourceID != scope.ResourceID {
		return domain.AuditEvent{}, controller.ErrAuditNotFound
	}
	return s.auditPublication(ctx, scope, work.Revision, work.WorkID, []clientv3.Cmp{recordCondition(keys.work, kv)})
}

func (s *Store) auditFromVersion(ctx context.Context, scope controller.AtomicCommit, keys commitKeys, kv *mvccpb.KeyValue) (domain.AuditEvent, error) {
	var version versionRecord
	if !durableAuthRecord(kv, 2*maxIntentBytes) || decode(kv.Value, &version) != nil || version.Revision == 0 ||
		version.TenantID != scope.TenantID || version.ResourceID != scope.ResourceID ||
		string(kv.Key) != keysFor(s.root, scope, version.Revision, "").version {
		return domain.AuditEvent{}, controller.ErrOutcomeUnknown
	}
	conditions := []clientv3.Cmp{recordCondition(string(kv.Key), kv)}
	index := keysFor(s.root, scope, version.Revision, "").workIndex
	rows, err := s.readAuthorizedWorkRanges(ctx, scope, keys, conditions, []clientv3.Op{clientv3.OpGet(index)})
	if err != nil {
		return domain.AuditEvent{}, err
	}
	var workID string
	if len(rows[0].Kvs) != 0 {
		row := oneWorkListRow(rows[0])
		if !durableAuthRecord(row, 256) || !immutableKV(row) || row.CreateRevision != kv.CreateRevision || !validWorkID(string(row.Value)) {
			return domain.AuditEvent{}, controller.ErrOutcomeUnknown
		}
		workID = string(row.Value)
		conditions = append(conditions, recordCondition(index, row))
	} else {
		lookups, err := s.readAuthorizedWorkRanges(ctx, scope, keys, conditions, []clientv3.Op{
			clientv3.OpGet(keys.work, clientv3.WithPrefix(), clientv3.WithKeysOnly(),
				clientv3.WithMinModRev(kv.ModRevision), clientv3.WithMaxModRev(kv.ModRevision), clientv3.WithLimit(3)),
		})
		if err != nil {
			return domain.AuditEvent{}, err
		}
		var ok bool
		workID, ok = legacyWorkListID(keys.work, lookups[0], kv.ModRevision)
		if !ok {
			return domain.AuditEvent{}, controller.ErrOutcomeUnknown
		}
	}
	return s.auditPublication(ctx, scope, version.Revision, workID, conditions)
}

func (s *Store) auditPublication(ctx context.Context, scope controller.AtomicCommit, revision uint64, workID string, checks []clientv3.Cmp) (domain.AuditEvent, error) {
	keys := keysFor(s.root, scope, revision, workID)
	rows, err := s.readAuthorizedWorkRanges(ctx, scope, keys, checks, []clientv3.Op{
		clientv3.OpGet(keys.version), clientv3.OpGet(keys.work), clientv3.OpGet(keys.audit), clientv3.OpGet(releaseKey(keys)),
		clientv3.OpGet(auditProjectionKey(s.root, scope.TenantID, workID)),
	})
	if err != nil {
		return domain.AuditEvent{}, err
	}
	records := make([]*mvccpb.KeyValue, len(rows))
	for i, row := range rows {
		records[i] = oneWorkListRow(row)
	}
	historical, err := decodeAuditPublication(records[:4], scope.TenantID, scope.ResourceID, revision, workID)
	if err != nil || records[4] == nil && len(rows[4].Kvs) == 0 {
		return historical, err
	}
	var modern domain.AuditEvent
	if !durableAuthRecord(records[4], maxAuditRecordBytes) || !immutableKV(records[4]) || records[4].CreateRevision != records[2].CreateRevision ||
		decode(records[4].Value, &modern) != nil || !modern.Valid() || modern.Mutation == "" || modern.BaselineRevision == nil {
		return domain.AuditEvent{}, controller.ErrOutcomeUnknown
	}
	shared := modern
	shared.Mutation, shared.Authorization, shared.BaselineRevision = "", nil, nil
	shared.OccurredAt, shared.NodeID, shared.SubjectID, shared.PolicyResourceID = "", "", "", ""
	if shared != historical {
		return domain.AuditEvent{}, controller.ErrOutcomeUnknown
	}
	return modern, nil
}

func decodeAuditPublication(records []*mvccpb.KeyValue, tenant, resource string, revision uint64, workID string) (domain.AuditEvent, error) {
	var a auditRecord
	var work workRecord
	var version versionRecord
	if len(records) != 4 || !durableAuthRecord(records[0], 2*maxIntentBytes) || !durableAuthRecord(records[1], maxAuditRecordBytes) ||
		!durableAuthRecord(records[2], maxAuditRecordBytes) ||
		verifyHistory(records, tenant, resource, revision, workID, "", "") != nil ||
		decode(records[0].Value, &version) != nil || decode(records[1].Value, &work) != nil || decode(records[2].Value, &a) != nil {
		return domain.AuditEvent{}, controller.ErrOutcomeUnknown
	}
	event := auditFromHistory(a, work, version)
	if !event.Valid() {
		return domain.AuditEvent{}, controller.ErrOutcomeUnknown
	}
	return event, nil
}

// AuditProjectionBatch reads immutable facts in transaction order. The
// PostgreSQL projection can restart from zero after interruption or loss.
func (s *Store) AuditProjectionBatch(ctx context.Context, after int64) ([]domain.AuditEvent, int64, error) {
	if s == nil || s.client == nil || s.writer == nil || after < 0 || after == math.MaxInt64 {
		return nil, after, ErrIndependentEpochRequired
	}
	read := clientv3.OpGet(auditProjectionPrefix(s.root), clientv3.WithPrefix(), clientv3.WithMinCreateRev(after+1),
		clientv3.WithSort(clientv3.SortByCreateRevision, clientv3.SortAscend), clientv3.WithLimit(32))
	response, err := s.txn(ctx).Then(read).Commit()
	if err != nil || len(response.Responses) != 1 || response.Responses[0].GetResponseRange() == nil {
		return nil, after, fmt.Errorf("audit projection source is unavailable")
	}
	next := after
	var events []domain.AuditEvent
	for _, row := range response.Responses[0].GetResponseRange().Kvs {
		var event domain.AuditEvent
		if !durableAuthRecord(row, maxAuditRecordBytes) || !immutableKV(row) || row.CreateRevision <= next ||
			decode(row.Value, &event) != nil || !event.Valid() || string(row.Key) != auditProjectionKey(s.root, event.TenantID, event.ID) {
			return nil, after, fmt.Errorf("audit projection source contains an invalid event")
		}
		events = append(events, event)
		next = row.CreateRevision
	}
	return events, next, nil
}

func auditMutation(kind commitKind) domain.AuditMutation {
	switch kind {
	case commitRoleBinding:
		return domain.AuditRoleBinding
	case commitObjectLibrary:
		return domain.AuditObjectLibrary
	case commitEgressTarget:
		return domain.AuditEgressTarget
	default:
		return domain.AuditIntent
	}
}

// AuditLegacyProjectionBatch scans key names in bounded pages for the
// publication facts already present before the audit projection was added.
func (s *Store) AuditLegacyProjectionBatch(ctx context.Context, after string) ([]domain.AuditEvent, string, error) {
	if s == nil || s.client == nil || s.writer == nil {
		return nil, after, ErrIndependentEpochRequired
	}
	prefix := s.root + "/tenants/"
	start := prefix
	if after != "" {
		start = after + "\x00"
	}
	read := clientv3.OpGet(start, clientv3.WithRange(clientv3.GetPrefixRangeEnd(prefix)), clientv3.WithKeysOnly(),
		clientv3.WithSort(clientv3.SortByKey, clientv3.SortAscend), clientv3.WithLimit(64))
	ranges, err := s.txn(ctx).Then(read).Commit()
	if err != nil || len(ranges.Responses) != 1 || ranges.Responses[0].GetResponseRange() == nil {
		return nil, after, controller.ErrOutcomeUnknown
	}
	page := ranges.Responses[0].GetResponseRange()
	var lookups []clientv3.Op
	for _, row := range page.Kvs {
		key := string(row.Key)
		suffix, scoped := strings.CutPrefix(key, prefix)
		if !scoped || key <= after {
			return nil, after, controller.ErrOutcomeUnknown
		}
		parts := strings.Split(suffix, "/")
		if len(parts) == 3 && parts[1] == "audit" {
			lookups = append(lookups, clientv3.OpGet(key))
		}
	}
	var events []domain.AuditEvent
	if len(lookups) > 0 {
		rows, err := s.txn(ctx).Then(lookups...).Commit()
		if err != nil || len(rows.Responses) != len(lookups) {
			return nil, after, controller.ErrOutcomeUnknown
		}
		for i, response := range rows.Responses {
			row := oneWorkListRow(response.GetResponseRange())
			legacy, err := s.legacyAuditPublication(ctx, row, string(lookups[i].KeyBytes()))
			if err != nil {
				return nil, after, err
			}
			if legacy.ID != "" {
				events = append(events, legacy)
			}
		}
	}
	if !page.More {
		return events, "", nil
	}
	if len(page.Kvs) == 0 {
		return nil, after, controller.ErrOutcomeUnknown
	}
	return events, string(page.Kvs[len(page.Kvs)-1].Key), nil
}

func (s *Store) legacyAuditPublication(ctx context.Context, row *mvccpb.KeyValue, key string) (domain.AuditEvent, error) {
	var record auditRecord
	if !durableAuthRecord(row, maxAuditRecordBytes) || !immutableKV(row) || decode(row.Value, &record) != nil ||
		record.Revision == 0 || !validWorkID(record.WorkID) {
		return domain.AuditEvent{}, controller.ErrOutcomeUnknown
	}
	scope := controller.AtomicCommit{TenantID: record.TenantID, ResourceID: record.ResourceID}
	keys := keysFor(s.root, scope, record.Revision, record.WorkID)
	if key != keys.audit {
		return domain.AuditEvent{}, controller.ErrOutcomeUnknown
	}
	projectionKey := auditProjectionKey(s.root, record.TenantID, record.WorkID)
	current, err := s.txn(ctx).If(recordCondition(keys.audit, row)).Then(clientv3.OpGet(projectionKey)).Commit()
	if err != nil || !current.Succeeded {
		return domain.AuditEvent{}, controller.ErrOutcomeUnknown
	}
	projected, err := transactionReads(current.Responses, 1)
	if err != nil {
		return domain.AuditEvent{}, controller.ErrOutcomeUnknown
	}
	if projected[0] != nil {
		if !durableAuthRecord(projected[0], maxAuditRecordBytes) || !immutableKV(projected[0]) ||
			projected[0].CreateRevision != row.CreateRevision {
			return domain.AuditEvent{}, controller.ErrOutcomeUnknown
		}
		return domain.AuditEvent{}, nil
	}
	history, err := s.txn(ctx).If(recordCondition(keys.audit, row), clientv3.Compare(clientv3.Version(projectionKey), "=", 0)).Then(
		clientv3.OpGet(keys.version), clientv3.OpGet(keys.work), clientv3.OpGet(releaseKey(keys))).Commit()
	if err != nil || !history.Succeeded {
		return domain.AuditEvent{}, controller.ErrOutcomeUnknown
	}
	records, err := transactionReads(history.Responses, 3)
	if err != nil {
		return domain.AuditEvent{}, controller.ErrOutcomeUnknown
	}
	return decodeAuditPublication([]*mvccpb.KeyValue{records[0], records[1], row, records[2]},
		record.TenantID, record.ResourceID, record.Revision, record.WorkID)
}
