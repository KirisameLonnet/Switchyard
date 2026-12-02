package etcd

import (
	"context"
	"math"
	"slices"
	"strings"

	"go.etcd.io/etcd/api/v3/etcdserverpb"
	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

func (s *Store) LookupEgressRegistrationReferences(ctx context.Context, scope controller.AtomicIntentRead) (domain.EgressRegistrationReferences, error) {
	state, err := s.readEgressRegistration(ctx, scope)
	if err != nil {
		return domain.EgressRegistrationReferences{}, err
	}
	if state.storage.Record.Revision == 0 {
		return domain.EgressRegistrationReferences{}, controller.ErrIntentNotFound
	}
	result, _, err := s.readEgressRegistrationReferences(ctx, state)
	return result, err
}

func (s *Store) readEgressRegistrationReferences(ctx context.Context, state egressRegistrationState) (domain.EgressRegistrationReferences, []clientv3.Cmp, error) {
	var out domain.EgressRegistrationReferences
	record := state.storage.Record
	workspaceKey := devicePolicyWorkspaceKey(s.root, record.Evidence.Selection.Interface.Scope.NodeRecoveryScope)
	tenant := s.root + "/tenants/" + component(record.TenantID)
	policyPrefix, resourcePrefix := tenant+"/policy-packages/", tenant+"/resources/"
	keys := func(prefix string) clientv3.Op {
		return clientv3.OpGet(prefix, clientv3.WithPrefix(), clientv3.WithKeysOnly(), clientv3.WithLimit(maxInventoryCatalogRecords+1))
	}
	snapshot, err := s.egressRegistrationTxn(ctx, state, clientv3.OpGet(workspaceKey), keys(policyPrefix), keys(resourcePrefix))
	if err != nil {
		return out, nil, err
	}
	if snapshot.Header == nil || snapshot.Header.Revision <= 0 || snapshot.Header.Revision == math.MaxInt64 || len(snapshot.Responses) != 3 {
		return out, nil, controller.ErrOutcomeUnknown
	}
	rows, err := transactionReads(snapshot.Responses[:1], 1)
	if err != nil {
		return out, nil, controller.ErrOutcomeUnknown
	}
	if rows[0] != nil {
		workspace, err := decodeDevicePolicyWorkspaceRecord(rows[0])
		if err != nil || workspace.Scope != record.Evidence.Selection.Interface.Scope.NodeRecoveryScope {
			return out, nil, controller.ErrOutcomeUnknown
		}
		for _, item := range workspace.RegisteredEgresses {
			if item.Resolution.Registration.EgressID == record.EgressID {
				out.Devices = append(out.Devices, domain.EgressDeviceReference{Scope: workspace.Scope, Subject: item.Subject})
			}
		}
	}
	bytes := 0
	drafts, err := egressPolicyReferenceKeys(snapshot.Responses[1].GetResponseRange(), policyPrefix, "draft", record.TenantID, &bytes)
	if err != nil {
		return out, nil, err
	}
	currents, err := egressPolicyReferenceKeys(snapshot.Responses[2].GetResponseRange(), resourcePrefix, "current", record.TenantID, &bytes)
	if err != nil {
		return out, nil, err
	}
	project := egressReferenceProjection{registration: record, policies: map[string]domain.EgressPolicyReference{}, archived: map[string]bool{}}
	revision := snapshot.Header.Revision
	if err := s.visitEgressReferenceRows(ctx, state, revision, drafts, &bytes, project.draft); err != nil {
		return out, nil, err
	}
	versions := make(map[string]string, len(currents))
	published := make(map[string]currentRecord, len(currents))
	if err := s.visitEgressReferenceRows(ctx, state, revision, currents, &bytes, func(resource string, row *mvccpb.KeyValue) error {
		if project.archived[resource] {
			return nil
		}
		current, err := readCurrent(row)
		if err != nil || !durableAuthRecord(row, 64<<10) || current.Revision == 0 {
			return controller.ErrOutcomeUnknown
		}
		keys := keysFor(s.root, controller.AtomicCommit{TenantID: record.TenantID, ResourceID: resource}, current.Revision, current.WorkID)
		versions[keys.version], published[resource] = resource, current
		return nil
	}); err != nil {
		return out, nil, err
	}
	if err := s.visitEgressReferenceRows(ctx, state, revision, versions, &bytes, func(resource string, row *mvccpb.KeyValue) error {
		var version versionRecord
		current := published[resource]
		if !immutableKV(row) || decode(row.Value, &version) != nil || version.TenantID != record.TenantID || version.ResourceID != resource ||
			version.Revision != current.Revision || version.Digest != current.Digest || digestBytes(version.Content) != version.Digest {
			return controller.ErrOutcomeUnknown
		}
		return project.add(resource, version.Content, 0, version.Revision)
	}); err != nil {
		return out, nil, err
	}
	for _, policy := range project.policies {
		if policy.DraftRevision != 0 || policy.PublishedRevision != 0 {
			out.Policies = append(out.Policies, policy)
		}
	}
	slices.SortFunc(out.Policies, func(a, b domain.EgressPolicyReference) int { return strings.Compare(a.ResourceID, b.ResourceID) })
	out.Revision = record.Revision
	guards := []clientv3.Cmp{recordCondition(workspaceKey, rows[0]),
		clientv3.Compare(clientv3.ModRevision(policyPrefix), "<", revision+1).WithPrefix(),
		clientv3.Compare(clientv3.ModRevision(resourcePrefix), "<", revision+1).WithPrefix()}
	return out, guards, nil
}

func egressPolicyReferenceKeys(response *etcdserverpb.RangeResponse, prefix, suffix, tenant string, size *int) (map[string]string, error) {
	if response == nil || response.More || len(response.Kvs) > maxInventoryCatalogRecords {
		return nil, controller.ErrOutcomeUnknown
	}
	keys := map[string]string{}
	for _, row := range response.Kvs {
		key := string(row.Key)
		*size += len(key)
		if *size > maxInventoryCatalogBytes || !strings.HasPrefix(key, prefix) {
			return nil, controller.ErrOutcomeUnknown
		}
		encoded, leaf, found := strings.Cut(strings.TrimPrefix(key, prefix), "/")
		if !found || leaf != suffix {
			continue
		}
		resource, ok := canonicalCatalogComponent(encoded)
		if !ok || row.Lease != 0 {
			return nil, controller.ErrOutcomeUnknown
		}
		if domain.ValidPolicyPackageScope(tenant, resource) {
			keys[key] = resource
		}
	}
	return keys, nil
}

func (s *Store) visitEgressReferenceRows(ctx context.Context, state egressRegistrationState, revision int64, keys map[string]string, size *int,
	visit func(string, *mvccpb.KeyValue) error) error {
	var batchKeys []string
	var reads []clientv3.Op
	flush := func() error {
		if len(reads) == 0 {
			return nil
		}
		out, err := s.egressRegistrationTxn(ctx, state, reads...)
		if err != nil {
			return err
		}
		rows, err := transactionReads(out.Responses, len(reads))
		if err != nil {
			return controller.ErrOutcomeUnknown
		}
		for i, row := range rows {
			if row == nil || row.Lease != 0 {
				return controller.ErrOutcomeUnknown
			}
			*size += len(row.Key) + len(row.Value)
			if *size > maxInventoryCatalogBytes {
				return controller.ErrOutcomeUnknown
			}
			if err := visit(keys[batchKeys[i]], row); err != nil {
				return err
			}
		}
		batchKeys, reads = batchKeys[:0], reads[:0]
		return nil
	}
	for key := range keys {
		batchKeys = append(batchKeys, key)
		reads = append(reads, clientv3.OpGet(key, clientv3.WithRev(revision)))
		if len(reads) == 64 {
			if err := flush(); err != nil {
				return err
			}
		}
	}
	return flush()
}

type egressReferenceProjection struct {
	registration domain.EgressRegistration
	policies     map[string]domain.EgressPolicyReference
	archived     map[string]bool
}

func (p egressReferenceProjection) draft(resource string, row *mvccpb.KeyValue) error {
	var draft policyPackageStorage
	if !durableAuthRecord(row, maxPolicyPackageRecord) || decode(row.Value, &draft) != nil ||
		!validPolicyPackageStorage(draft, p.registration.TenantID, resource) {
		return controller.ErrOutcomeUnknown
	}
	if draft.Record.Archived {
		p.archived[resource] = true
		return nil
	}
	p.policies[resource] = domain.EgressPolicyReference{ResourceID: resource, Name: draft.Record.Name}
	return p.add(resource, draft.Record.Draft, draft.Record.Revision, 0)
}

func (p egressReferenceProjection) add(resource string, raw []byte, draft, published uint64) error {
	ids, err := compiler.IntentRegisteredEgressIDs(p.registration.TenantID, raw)
	if err != nil {
		return controller.ErrOutcomeUnknown
	}
	if slices.Contains(ids, p.registration.EgressID) {
		row := p.policies[resource]
		row.ResourceID = resource
		row.DraftRevision = max(row.DraftRevision, draft)
		row.PublishedRevision = max(row.PublishedRevision, published)
		p.policies[resource] = row
	}
	return nil
}

// A concurrent archive and the creation of a new policy reference cannot both
// commit, including when the target policy has never been published before.
func (s *Store) pinPolicyRegisteredEgresses(ctx context.Context, tenant string, fence domain.AuthFencePreconditions, content []byte) ([]clientv3.Cmp, error) {
	if len(content) == 0 {
		return nil, nil
	}
	ids, err := compiler.IntentRegisteredEgressIDs(tenant, content)
	if err != nil {
		return nil, controller.ErrInvalidRequest
	}
	guards := make([]clientv3.Cmp, 0, len(ids))
	for _, id := range ids {
		scope := controller.AtomicIntentRead{TenantID: tenant, ResourceID: domain.EgressTargetResourceID(tenant, id), AuthorizationFence: fence}
		state, err := s.readEgressRegistration(ctx, scope)
		if err != nil {
			return nil, err
		}
		if state.storage.Record.Revision == 0 || state.storage.Record.Archived {
			return nil, domain.ErrEgressRegistrationArchived
		}
		guards = append(guards, recordCondition(state.archive, nil))
	}
	return guards, nil
}
