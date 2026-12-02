package etcd

import (
	"context"
	"slices"
	"sort"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

const auditSearchScanLimit = 32
const auditSearchResourcesPerRead = 16

type auditSearchEntry struct {
	auditListEntry
	resource string
}

// SearchAudit merges only ranges admitted by one exact authorization fence.
// It resolves at most one bounded slice of history, including legacy Work
// absent from the asynchronously rebuilt PostgreSQL projection.
func (s *Store) SearchAudit(ctx context.Context, request controller.AtomicAuditSearch) (controller.AuditPage, error) {
	if s == nil || s.client == nil || s.writer == nil {
		return controller.AuditPage{}, ErrIndependentEpochRequired
	}
	if request.PageSize == 0 || request.PageSize > controller.MaxAuditPageSize || request.Before < 0 || request.Before == 1 ||
		len(request.Resources) == 0 || len(request.Resources) > controller.MaxAuditSearchResources || !request.Filters.Valid() ||
		!slices.IsSorted(request.Resources) || request.Fence.TenantID != request.TenantID {
		return controller.AuditPage{}, controller.ErrInvalidRequest
	}
	for i, resource := range request.Resources {
		if !sandboxNodeID(resource) || i > 0 && request.Resources[i-1] == resource {
			return controller.AuditPage{}, controller.ErrInvalidRequest
		}
	}
	entries, err := s.auditSearchEntries(ctx, request)
	if err != nil {
		return controller.AuditPage{}, err
	}
	page := controller.AuditPage{Events: make([]domain.AuditEvent, 0, request.PageSize)}
	for index, entry := range entries[:min(len(entries), auditSearchScanLimit)] {
		event, err := s.resolveAuditSearchEntry(ctx, request, entry)
		if err != nil {
			return controller.AuditPage{}, err
		}
		if request.Filters.Matches(event) {
			page.Events = append(page.Events, event)
		}
		if len(page.Events) == int(request.PageSize) || index+1 == auditSearchScanLimit {
			if index+1 < len(entries) {
				page.NextBefore = entry.row.CreateRevision
			}
			break
		}
	}
	// A revocation between merging groups cannot leak data from an old page.
	scope := auditSearchScope(request, request.Resources[0])
	if _, err := s.readAuthorizedWorkRanges(ctx, scope, keysFor(s.root, scope, 0, ""), nil, nil); err != nil {
		return controller.AuditPage{}, err
	}
	return page, nil
}

func (s *Store) auditSearchEntries(ctx context.Context, request controller.AtomicAuditSearch) ([]auditSearchEntry, error) {
	first := auditSearchScope(request, request.Resources[0])
	firstKeys := keysFor(s.root, first, 0, "")
	horizon, err := s.txn(ctx).If(s.authConditions(firstKeys, request.Fence)...).Then(clientv3.OpGet(firstKeys.fence), clientv3.OpGet(firstKeys.epoch)).Commit()
	if err != nil || horizon == nil || horizon.Header == nil {
		return nil, controller.ErrOutcomeUnknown
	}
	if !horizon.Succeeded {
		return nil, controller.ErrAuthorizationChanged
	}
	fence, err := transactionReads(horizon.Responses, 2)
	if err != nil || !validFence(fence[0], fence[1], first) {
		return nil, controller.ErrAuthorizationChanged
	}
	revision := clientv3.WithRev(horizon.Header.Revision)
	options := []clientv3.OpOption{clientv3.WithPrefix(), clientv3.WithLimit(auditSearchScanLimit + 1), clientv3.WithKeysOnly(), revision}
	if request.Before != 0 {
		options = append(options, clientv3.WithMaxCreateRev(request.Before-1))
	}
	attemptOptions := append(slices.Clone(options), clientv3.WithSort(clientv3.SortByCreateRevision, clientv3.SortDescend))
	versionOptions := append(slices.Clone(options), clientv3.WithSort(clientv3.SortByKey, clientv3.SortDescend))
	var entries []auditSearchEntry
	for group := range slices.Chunk(request.Resources, auditSearchResourcesPerRead) {
		var reads []clientv3.Op
		for _, resource := range group {
			scope := auditSearchScope(request, resource)
			keys := keysFor(s.root, scope, 0, "")
			reads = append(reads,
				clientv3.OpGet(auditResourcePrefix(s.root, scope.TenantID, scope.ResourceID), attemptOptions...),
				clientv3.OpGet(keys.history, versionOptions...), clientv3.OpGet(keys.current, revision), clientv3.OpGet(keys.identity, revision))
		}
		first := auditSearchScope(request, group[0])
		rows, err := s.readAuthorizedWorkRanges(ctx, first, keysFor(s.root, first, 0, ""), nil, reads)
		if err != nil {
			return nil, err
		}
		for i, resource := range group {
			scope := auditSearchScope(request, resource)
			keys := keysFor(s.root, scope, 0, "")
			groupRows := rows[i*4 : i*4+4]
			if !auditVersionsConsecutive(groupRows[1], keys.history) || request.Before == 0 && !auditCurrentMatches(groupRows[2], groupRows[3], groupRows[1], scope) {
				return nil, controller.ErrOutcomeUnknown
			}
			for kind, scan := range groupRows[:2] {
				for _, row := range scan.Kvs {
					if !immutableKV(row) || row.Lease != 0 {
						return nil, controller.ErrOutcomeUnknown
					}
					entries = append(entries, auditSearchEntry{auditListEntry: auditListEntry{row: row, attempt: kind == 0}, resource: resource})
				}
			}
		}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].row.CreateRevision > entries[j].row.CreateRevision })
	for i := 1; i < len(entries); i++ {
		if entries[i-1].row.CreateRevision == entries[i].row.CreateRevision {
			return nil, controller.ErrOutcomeUnknown
		}
	}
	return entries, nil
}

func (s *Store) resolveAuditSearchEntry(ctx context.Context, request controller.AtomicAuditSearch, entry auditSearchEntry) (domain.AuditEvent, error) {
	scope := auditSearchScope(request, entry.resource)
	keys := keysFor(s.root, scope, 0, "")
	key := string(entry.row.Key)
	rows, err := s.readAuthorizedWorkRanges(ctx, scope, keys, []clientv3.Cmp{recordCondition(key, entry.row)}, []clientv3.Op{clientv3.OpGet(key)})
	if err != nil {
		return domain.AuditEvent{}, err
	}
	row := oneWorkListRow(rows[0])
	if entry.attempt {
		return readAuditResourceEvent(row, auditResourcePrefix(s.root, scope.TenantID, scope.ResourceID), scope.TenantID, scope.ResourceID)
	}
	return s.auditFromVersion(ctx, scope, keys, row)
}

func auditSearchScope(request controller.AtomicAuditSearch, resource string) controller.AtomicCommit {
	return auditReadScope(controller.AtomicAuditScope{TenantID: request.TenantID, ResourceID: resource, Fence: request.Fence})
}
