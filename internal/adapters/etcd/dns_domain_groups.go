package etcd

import (
	"cmp"
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

type dnsGroupReceipt struct {
	RequestSHA256 string                 `json:"requestSha256"`
	Reference     domain.DNSGroupVersion `json:"reference"`
}

func (s *Store) dnsGroupScope(scope domain.DNSRuleSourceScope, actor string, fence domain.AuthFencePreconditions) (dnsRuleSourceHead, error) {
	var head dnsRuleSourceHead
	if s == nil || s.writer == nil || !compiler.ValidDNSRuleSourceScope(scope) || !sandboxNodeID(actor) {
		return head, controller.ErrInvalidRequest
	}
	if fence.TenantID != scope.TenantID || fence.AuthorityEpoch != s.writer.head.Epoch || fence.FenceRevision == 0 || fence.EpochRevision == 0 {
		return head, controller.ErrAuthorizationChanged
	}
	head.scope = controller.AtomicCommit{TenantID: scope.TenantID, ResourceID: scope.ResourceID(), ActorID: actor, AuthorizationFence: fence}
	keys := keysFor(s.root, head.scope, 0, "")
	head.key = keys.current + "-dns-domain-groups"
	head.conditions = s.authConditions(keys, fence)
	return head, nil
}

func dnsGroupSummaryKey(base, id string) string { return base + "/current/" + component(id) }
func dnsGroupVersionKey(base, id string, revision uint64) string {
	return base + "/versions/" + component(id) + "/" + strconv.FormatUint(revision, 10)
}

func (s *Store) ListDNSDomainGroups(ctx context.Context, scope domain.DNSRuleSourceScope, fence domain.AuthFencePreconditions) ([]domain.DNSDomainGroupSummary, error) {
	head, err := s.dnsGroupScope(scope, "dns-domain-group-reader", fence)
	if err != nil {
		return nil, err
	}
	prefix := head.key + "/current/"
	reply, err := s.dnsRuleSourceTxn(ctx, head, clientv3.OpGet(prefix, clientv3.WithPrefix(), clientv3.WithLimit(compiler.MaxDNSDomainGroups+1)))
	if err != nil {
		return nil, err
	}
	rows := reply.Responses[0].GetResponseRange()
	if rows == nil || rows.More || len(rows.Kvs) > compiler.MaxDNSDomainGroups {
		return nil, controller.ErrOutcomeUnknown
	}
	result := make([]domain.DNSDomainGroupSummary, 0, len(rows.Kvs))
	for _, row := range rows.Kvs {
		var summary domain.DNSDomainGroupSummary
		if !decodeDNSRuleSourceRow(row, &summary) || !groupReferenceMatchesScope(summary.Reference, scope) || !compiler.ValidDNSDomainGroupSummary(summary) ||
			string(row.Key) != dnsGroupSummaryKey(head.key, summary.Reference.GroupID) {
			return nil, controller.ErrOutcomeUnknown
		}
		result = append(result, summary)
	}
	slices.SortFunc(result, func(a, b domain.DNSDomainGroupSummary) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Reference.GroupID, b.Reference.GroupID))
	})
	return result, nil
}

func (s *Store) LookupDNSDomainGroup(ctx context.Context, scope domain.DNSRuleSourceScope, fence domain.AuthFencePreconditions, id string, revision *uint64) (domain.DNSDomainGroupRecord, error) {
	var empty domain.DNSDomainGroupRecord
	if !compiler.ValidDNSDomainGroupID(id) || revision != nil && *revision == 0 {
		return empty, controller.ErrInvalidRequest
	}
	head, err := s.dnsGroupScope(scope, "dns-domain-group-reader", fence)
	if err != nil {
		return empty, err
	}
	if revision != nil {
		return s.readDNSDomainGroupVersion(ctx, head, scope, id, *revision)
	}
	key := dnsGroupSummaryKey(head.key, id)
	reply, err := s.dnsRuleSourceTxn(ctx, head, clientv3.OpGet(key))
	if err != nil {
		return empty, err
	}
	rows, err := transactionReads(reply.Responses, 1)
	if err != nil {
		return empty, controller.ErrOutcomeUnknown
	}
	if rows[0] == nil {
		return empty, controller.ErrIntentNotFound
	}
	summary, ok := decodeDNSGroupSummary(rows[0], scope, id)
	if !ok {
		return empty, controller.ErrOutcomeUnknown
	}
	head.conditions = append(head.conditions, recordCondition(key, rows[0]))
	result, err := s.readDNSDomainGroupVersion(ctx, head, scope, id, summary.Reference.Revision)
	if err == nil && result.Summary() != summary {
		return empty, controller.ErrOutcomeUnknown
	}
	return result, err
}

func (s *Store) SaveDNSDomainGroup(ctx context.Context, save domain.DNSDomainGroupSave, actor string, fence domain.AuthFencePreconditions, now time.Time) (domain.DNSDomainGroupRecord, error) {
	var empty domain.DNSDomainGroupRecord
	save, err := compiler.CanonicalDNSDomainGroupSave(save)
	if err != nil {
		return empty, err
	}
	head, err := s.dnsGroupScope(save.Scope, actor, fence)
	if err != nil {
		return empty, err
	}
	id := save.AssignedGroupID(actor)
	index := dnsGroupSummaryKey(head.key, id)
	operation := head.key + "/operations/" + component(actor) + "/" + component(save.OperationID)
	boundary := head.key + "/catalog-revision"
	requestDigest := save.RequestDigest(actor)
	reply, err := s.dnsRuleSourceTxn(ctx, head, clientv3.OpGet(index), clientv3.OpGet(operation), clientv3.OpGet(boundary),
		clientv3.OpGet(head.key+"/current/", clientv3.WithPrefix(), clientv3.WithCountOnly()))
	if err != nil {
		return empty, err
	}
	rows, err := transactionReads(reply.Responses[:3], 3)
	if err != nil || reply.Responses[3].GetResponseRange() == nil {
		return empty, controller.ErrOutcomeUnknown
	}
	if rows[1] != nil {
		var prior dnsGroupReceipt
		if !immutableKV(rows[1]) || !decodeDNSRuleSourceRow(rows[1], &prior) || !validDigest(prior.RequestSHA256) || !groupReferenceMatchesScope(prior.Reference, save.Scope) ||
			!compiler.ValidDNSDomainGroupReference(prior.Reference) {
			return empty, controller.ErrOutcomeUnknown
		}
		if prior.RequestSHA256 != requestDigest || prior.Reference.GroupID != id {
			return empty, controller.ErrIdempotencyConflict
		}
		record, err := s.readDNSDomainGroupVersion(ctx, head, save.Scope, id, prior.Reference.Revision)
		if err == nil && record.Group.Version != prior.Reference {
			return empty, controller.ErrOutcomeUnknown
		}
		return record, err
	}
	active, err := s.pinOpenObjectLibrary(ctx, head.scope, keysFor(s.root, head.scope, 0, ""))
	if err != nil {
		return empty, err
	}
	head.conditions = append(head.conditions, active)
	var previous uint64
	if rows[0] != nil {
		summary, ok := decodeDNSGroupSummary(rows[0], save.Scope, id)
		if !ok {
			return empty, controller.ErrOutcomeUnknown
		}
		previous = summary.Reference.Revision
	}
	if previous != save.ExpectedRevision {
		return empty, controller.ErrRevisionConflict
	}
	count := reply.Responses[3].GetResponseRange().Count
	if (rows[2] == nil) != (count == 0) || count > compiler.MaxDNSDomainGroups || rows[2] != nil && !durableAuthRecord(rows[2], 128) {
		return empty, controller.ErrOutcomeUnknown
	}
	if previous == 0 && count == compiler.MaxDNSDomainGroups {
		return empty, compiler.ErrDNSDomainGroupInvalid
	}
	sources, sourcePins, err := s.dnsDomainGroupSources(ctx, head, save)
	if err != nil {
		return empty, err
	}
	next, err := compiler.BuildDNSDomainGroupRecord(save, sources, actor, now)
	if err != nil {
		return empty, err
	}
	data, err := json.Marshal(next)
	if err != nil || len(data) > compiler.DNSDomainGroupStorageLimit {
		return empty, compiler.ErrDNSDomainGroupInvalid
	}
	summary, _ := json.Marshal(next.Summary())
	version := dnsGroupVersionKey(head.key, id, next.Group.Version.Revision)
	receipt, _ := json.Marshal(dnsGroupReceipt{RequestSHA256: requestDigest, Reference: next.Group.Version})
	head.conditions = append(head.conditions, sourcePins...)
	head.conditions = append(head.conditions, recordCondition(index, rows[0]), recordCondition(operation, nil), recordCondition(boundary, rows[2]), recordCondition(version, nil))
	_, err = s.dnsRuleSourceTxn(ctx, head, clientv3.OpPut(index, string(summary)), clientv3.OpPut(version, string(data)),
		clientv3.OpPut(operation, string(receipt)), clientv3.OpPut(boundary, requestDigest))
	if err != nil {
		return empty, err
	}
	return next, nil
}

func (s *Store) dnsDomainGroupSources(ctx context.Context, head dnsRuleSourceHead, save domain.DNSDomainGroupSave) ([]domain.DNSRuleSourceEntry, []clientv3.Cmp, error) {
	if len(save.Sources) == 0 {
		return nil, nil, nil
	}
	keys := keysFor(s.root, head.scope, 0, "")
	versions := make(map[uint64]domain.DNSRuleSourceSnapshot)
	result := make([]domain.DNSRuleSourceEntry, 0, len(save.Sources))
	checks := make([]clientv3.Cmp, 0, len(save.Sources))
	for _, ref := range save.Sources {
		snapshot, found := versions[ref.Generation]
		if !found {
			key := inputGenerationKey(keys.current+"-dns-rule-sources", ref.Generation)
			reply, err := s.dnsRuleSourceTxn(ctx, head, clientv3.OpGet(key))
			if err != nil {
				return nil, nil, err
			}
			rows, err := transactionReads(reply.Responses, 1)
			if err != nil {
				return nil, nil, controller.ErrOutcomeUnknown
			}
			if rows[0] == nil {
				return nil, nil, controller.ErrPlanConflict
			}
			if !immutableKV(rows[0]) || !decodeDNSRuleSourceRow(rows[0], &snapshot) || !compiler.ValidDNSRuleSourceSnapshot(snapshot) ||
				snapshot.Scope != save.Scope || snapshot.Generation != ref.Generation {
				return nil, nil, controller.ErrOutcomeUnknown
			}
			versions[ref.Generation] = snapshot
			checks = append(checks, recordCondition(key, rows[0]))
		}
		index := slices.IndexFunc(snapshot.Sources, func(e domain.DNSRuleSourceEntry) bool {
			return e.Pin.SourceID == ref.SourceID && e.Pin.UpstreamDigest == ref.Digest
		})
		if index < 0 {
			return nil, nil, controller.ErrPlanConflict
		}
		result = append(result, snapshot.Sources[index])
	}
	return result, checks, nil
}

func (s *Store) readDNSDomainGroupVersion(ctx context.Context, head dnsRuleSourceHead, scope domain.DNSRuleSourceScope, id string, revision uint64) (domain.DNSDomainGroupRecord, error) {
	group, _, err := s.readPinnedDNSDomainGroupVersion(ctx, head, scope, id, revision)
	return group, err
}

func (s *Store) readPinnedDNSDomainGroupVersion(ctx context.Context, head dnsRuleSourceHead, scope domain.DNSRuleSourceScope, id string, revision uint64) (domain.DNSDomainGroupRecord, clientv3.Cmp, error) {
	var empty domain.DNSDomainGroupRecord
	key := dnsGroupVersionKey(head.key, id, revision)
	reply, err := s.dnsRuleSourceTxn(ctx, head, clientv3.OpGet(key))
	if err != nil {
		return empty, clientv3.Cmp{}, err
	}
	rows, err := transactionReads(reply.Responses, 1)
	if err != nil {
		return empty, clientv3.Cmp{}, controller.ErrOutcomeUnknown
	}
	if rows[0] == nil {
		return empty, clientv3.Cmp{}, controller.ErrIntentNotFound
	}
	var found domain.DNSDomainGroupRecord
	if !immutableKV(rows[0]) || !decodeDNSRuleSourceRow(rows[0], &found) || !compiler.ValidDNSDomainGroupRecord(found) ||
		!groupReferenceMatchesScope(found.Group.Version, scope) || found.Group.Version.GroupID != id || found.Group.Version.Revision != revision {
		return empty, clientv3.Cmp{}, controller.ErrOutcomeUnknown
	}
	return found, recordCondition(key, rows[0]), nil
}

func decodeDNSGroupSummary(row *mvccpb.KeyValue, scope domain.DNSRuleSourceScope, id string) (domain.DNSDomainGroupSummary, bool) {
	var summary domain.DNSDomainGroupSummary
	ok := decodeDNSRuleSourceRow(row, &summary) && compiler.ValidDNSDomainGroupSummary(summary) && groupReferenceMatchesScope(summary.Reference, scope) && summary.Reference.GroupID == id
	return summary, ok
}

func groupReferenceMatchesScope(ref domain.DNSGroupVersion, scope domain.DNSRuleSourceScope) bool {
	return ref.TenantID == scope.TenantID && ref.LibraryID == scope.LibraryID
}
