package etcd

import (
	"context"
	"maps"
	"math"
	"slices"
	"strings"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

func (s *Store) LookupObjectLibraryReferences(ctx context.Context, request controller.AtomicIntentRead) (domain.ObjectLibraryReferences, error) {
	var empty domain.ObjectLibraryReferences
	scope, err := s.objectLibraryLifecycleScope(ctx, request.TenantID, request.ResourceID, "object-library-references-read", request.AuthorizationFence)
	if err != nil {
		return empty, err
	}
	source, err := s.LookupObjectLibrarySources(ctx, request)
	if err != nil {
		return empty, err
	}
	keys := keysFor(s.root, scope, 0, "")
	snapshot, err := s.txn(ctx).If(s.authConditions(keys, request.AuthorizationFence)...).
		Then(clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch)).Commit()
	if err != nil || snapshot == nil || snapshot.Header == nil || snapshot.Header.Revision <= 0 || snapshot.Header.Revision == math.MaxInt64 {
		return empty, controller.ErrOutcomeUnknown
	}
	if !snapshot.Succeeded {
		return empty, controller.ErrAuthorizationChanged
	}
	rows, err := transactionReads(snapshot.Responses, 2)
	if err != nil || !validFence(rows[0], rows[1], scope) {
		return empty, controller.ErrAuthorizationChanged
	}
	policies := map[string]domain.ObjectLibraryPolicyReference{}
	devices := map[domain.RoleBindingSubject]bool{}
	_, err = s.scanObjectLibraryReferences(ctx, scope, keys, source.LibraryID, snapshot.Header.Revision,
		func(row domain.ObjectLibraryPolicyReference) error {
			prior := policies[row.ResourceID]
			row.DraftRevision = max(row.DraftRevision, prior.DraftRevision)
			row.PublishedRevision = max(row.PublishedRevision, prior.PublishedRevision)
			policies[row.ResourceID] = row
			return nil
		},
		func(subject domain.RoleBindingSubject) error {
			devices[subject] = true
			return nil
		})
	if err != nil {
		return empty, err
	}
	return domain.ObjectLibraryReferences{
		Policies: slices.SortedFunc(maps.Values(policies), func(a, b domain.ObjectLibraryPolicyReference) int {
			return strings.Compare(a.ResourceID, b.ResourceID)
		}),
		Devices: slices.SortedFunc(maps.Keys(devices), func(a, b domain.RoleBindingSubject) int {
			if node := strings.Compare(a.NodeID, b.NodeID); node != 0 {
				return node
			}
			if ingress := strings.Compare(a.IngressPointID, b.IngressPointID); ingress != 0 {
				return ingress
			}
			return strings.Compare(a.SubjectID, b.SubjectID)
		}),
	}, nil
}

func (s *Store) scanObjectLibraryReferences(ctx context.Context, scope controller.AtomicCommit, keys commitKeys, library string, revision int64,
	visitPolicy func(domain.ObjectLibraryPolicyReference) error, visitDevice func(domain.RoleBindingSubject) error) ([]clientv3.Cmp, error) {
	tenant := s.root + "/tenants/" + component(scope.TenantID)
	draftPrefix, resourcePrefix := tenant+"/policy-packages/", tenant+"/resources/"
	usesLibrary := func(raw []byte) (bool, error) {
		if len(raw) == 0 {
			return false, nil
		}
		ids, err := compiler.IntentObjectLibraryIDs(scope.TenantID, raw)
		if err != nil {
			return false, controller.ErrOutcomeUnknown
		}
		return slices.Contains(ids, library), nil
	}
	read := func(key string) (*mvccpb.KeyValue, error) {
		rows, err := s.readAuthorizedWorkRanges(ctx, scope, keys, nil, []clientv3.Op{clientv3.OpGet(key, clientv3.WithRev(revision))})
		if err != nil {
			return nil, err
		}
		return oneWorkListRow(rows[0]), nil
	}
	archived := map[string]bool{}
	names := map[string]string{}
	if err := s.scanPolicyReferences(ctx, scope, keys, revision, draftPrefix, func(key string) error {
		name, suffix, found := strings.Cut(strings.TrimPrefix(key, draftPrefix), "/")
		if !found || suffix != "draft" {
			return nil
		}
		resource, valid := canonicalCatalogComponent(name)
		if !valid {
			return controller.ErrOutcomeUnknown
		}
		row, err := read(key)
		if err != nil {
			return err
		}
		var draft policyPackageStorage
		if !durableAuthRecord(row, maxPolicyPackageRecord) || decode(row.Value, &draft) != nil || !validPolicyPackageStorage(draft, scope.TenantID, resource) {
			return controller.ErrOutcomeUnknown
		}
		if draft.Record.Archived {
			archived[resource] = true
			return nil
		}
		names[resource] = draft.Record.Name
		used, err := usesLibrary(draft.Record.Draft)
		if err != nil || !used {
			return err
		}
		return visitPolicy(domain.ObjectLibraryPolicyReference{ResourceID: resource, Name: draft.Record.Name, DraftRevision: draft.Record.Revision})
	}); err != nil {
		return nil, err
	}
	checked := map[domain.RoleBindingPolicy]bool{}
	inspect := func(ref domain.RoleBindingPolicy) (bool, error) {
		if used, found := checked[ref]; found {
			return used, nil
		}
		key := keysFor(s.root, controller.AtomicCommit{TenantID: scope.TenantID, ResourceID: ref.ResourceID}, ref.Revision, "").version
		row, err := read(key)
		if err != nil {
			return false, err
		}
		var version versionRecord
		if !immutableKV(row) || decode(row.Value, &version) != nil || version.TenantID != scope.TenantID || version.ResourceID != ref.ResourceID ||
			version.Revision != ref.Revision || version.Digest != ref.Digest || digestBytes(version.Content) != ref.Digest {
			return false, controller.ErrOutcomeUnknown
		}
		used, err := usesLibrary(version.Content)
		if err == nil {
			checked[ref] = used
		}
		return used, err
	}
	if err := s.scanPolicyReferences(ctx, scope, keys, revision, resourcePrefix, func(key string) error {
		name, suffix, found := strings.Cut(strings.TrimPrefix(key, resourcePrefix), "/")
		if !found || suffix != "current" {
			return nil
		}
		resource, valid := canonicalCatalogComponent(name)
		if !valid {
			return controller.ErrOutcomeUnknown
		}
		if archived[resource] || !domain.ValidPolicyPackageScope(scope.TenantID, resource) {
			return nil
		}
		row, err := read(key)
		if err != nil {
			return err
		}
		current, err := readCurrent(row)
		if err != nil || current.Revision == 0 {
			return controller.ErrOutcomeUnknown
		}
		used, err := inspect(domain.RoleBindingPolicy{TenantID: scope.TenantID, ResourceID: resource, Revision: current.Revision, Digest: current.Digest})
		if err != nil || !used {
			return err
		}
		return visitPolicy(domain.ObjectLibraryPolicyReference{ResourceID: resource, Name: names[resource], PublishedRevision: current.Revision})
	}); err != nil {
		return nil, err
	}
	pins, err := s.scanBoundPolicyReferences(ctx, scope, keys, revision, func(subject domain.RoleBindingSubject, ref domain.RoleBindingPolicy) error {
		used, err := inspect(ref)
		if err != nil || !used {
			return err
		}
		return visitDevice(subject)
	})
	if err != nil {
		return nil, err
	}
	return append(pins, clientv3.Compare(clientv3.ModRevision(draftPrefix), "<", revision+1).WithPrefix(),
		clientv3.Compare(clientv3.ModRevision(resourcePrefix), "<", revision+1).WithPrefix()), nil
}
