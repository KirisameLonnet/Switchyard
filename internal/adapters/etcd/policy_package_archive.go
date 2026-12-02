package etcd

import (
	"context"
	"math"
	"strings"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

// An archived template keeps its current pointer and immutable Work history.
// The archive and new references are ordered by the same etcd transactions.
func (s *Store) pinPolicyPackageArchive(ctx context.Context, read controller.AtomicIntentRead, state policyPackageState) ([]clientv3.Cmp, error) {
	scope := controller.AtomicCommit{TenantID: read.TenantID, ResourceID: read.ResourceID, ActorID: "policy-package-store", AuthorizationFence: read.AuthorizationFence}
	current, err := readCurrent(state.current)
	if err != nil || current.Revision == 0 {
		return nil, controller.ErrOutcomeUnknown
	}
	keys := keysFor(s.root, scope, current.Revision, current.WorkID)
	reads := []clientv3.Op{clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch)}
	reads = append(reads, routedDependencyReads(historyKeys(keys))...)
	checks := append(s.authConditions(keys, read.AuthorizationFence), recordCondition(keys.current, state.current))
	snapshot, err := s.txn(ctx).If(checks...).Then(reads...).Commit()
	if err != nil || snapshot == nil || !snapshot.Succeeded || snapshot.Header == nil ||
		snapshot.Header.Revision <= 0 || snapshot.Header.Revision == math.MaxInt64 {
		return nil, controller.ErrOutcomeUnknown
	}
	rows, err := transactionReads(snapshot.Responses, len(reads))
	if err != nil || !validFence(rows[0], rows[1], scope) ||
		verifyHistory(rows[2:], read.TenantID, read.ResourceID, current.Revision, current.WorkID, current.Digest, "") != nil {
		return nil, controller.ErrOutcomeUnknown
	}
	var work workRecord
	if decode(rows[3].Value, &work) != nil {
		return nil, controller.ErrOutcomeUnknown
	}
	if work.PlanHash != "" {
		return nil, domain.ErrPolicyPackageDeployed
	}

	return s.scanBoundPolicyReferences(ctx, scope, keys, snapshot.Header.Revision, func(_ domain.RoleBindingSubject, policy domain.RoleBindingPolicy) error {
		if policy.ResourceID == scope.ResourceID {
			return domain.ErrPolicyPackageInUse
		}
		return nil
	})
}

// Both prefixes include records created before archive-aware releases. Range
// compares catch newly created references after the point-in-time scan.
func (s *Store) scanBoundPolicyReferences(ctx context.Context, scope controller.AtomicCommit, keys commitKeys, revision int64,
	visit func(domain.RoleBindingSubject, domain.RoleBindingPolicy) error) ([]clientv3.Cmp, error) {
	tenant := s.root + "/tenants/" + component(scope.TenantID)
	rolePrefix := tenant + "/resources/" + component("role-binding")
	workspacePrefix := tenant + "/nodes/"
	if err := s.scanPolicyReferences(ctx, scope, keys, revision, rolePrefix, func(key string) error {
		return s.checkPolicyRoleReference(ctx, scope, keys, revision, key, visit)
	}); err != nil {
		return nil, err
	}
	if err := s.scanPolicyReferences(ctx, scope, keys, revision, workspacePrefix, func(key string) error {
		return s.checkPolicyWorkspaceReference(ctx, scope, keys, revision, key, visit)
	}); err != nil {
		return nil, err
	}
	return []clientv3.Cmp{
		clientv3.Compare(clientv3.ModRevision(rolePrefix), "<", revision+1).WithPrefix(),
		clientv3.Compare(clientv3.ModRevision(workspacePrefix), "<", revision+1).WithPrefix(),
	}, nil
}

func (s *Store) scanPolicyReferences(ctx context.Context, scope controller.AtomicCommit, keys commitKeys, rev int64, prefix string, visit func(string) error) error {
	start, end := prefix, clientv3.GetPrefixRangeEnd(prefix)
	for {
		rows, err := s.readAuthorizedWorkRanges(ctx, scope, keys, nil, []clientv3.Op{clientv3.OpGet(start,
			clientv3.WithRange(end), clientv3.WithSort(clientv3.SortByKey, clientv3.SortAscend),
			clientv3.WithKeysOnly(), clientv3.WithLimit(256), clientv3.WithRev(rev))})
		if err != nil {
			return err
		}
		page := rows[0]
		for _, row := range page.Kvs {
			key := string(row.Key)
			if !strings.HasPrefix(key, prefix) {
				return controller.ErrOutcomeUnknown
			}
			if err := visit(key); err != nil {
				return err
			}
		}
		if !page.More {
			return nil
		}
		if len(page.Kvs) == 0 {
			return controller.ErrOutcomeUnknown
		}
		start = string(page.Kvs[len(page.Kvs)-1].Key) + "\x00"
	}
}

func (s *Store) checkPolicyRoleReference(ctx context.Context, scope controller.AtomicCommit, keys commitKeys, rev int64, key string,
	visit func(domain.RoleBindingSubject, domain.RoleBindingPolicy) error) error {
	resourcePrefix := s.root + "/tenants/" + component(scope.TenantID) + "/resources/"
	name, suffix, found := strings.Cut(strings.TrimPrefix(key, resourcePrefix), "/")
	if !found || suffix != "current" {
		return nil
	}
	resource, valid := canonicalCatalogComponent(name)
	if !valid || !domain.IsRoleBindingResourceID(resource) {
		return controller.ErrOutcomeUnknown
	}
	rows, err := s.readAuthorizedWorkRanges(ctx, scope, keys, nil, []clientv3.Op{clientv3.OpGet(key, clientv3.WithRev(rev))})
	if err != nil {
		return err
	}
	row := oneWorkListRow(rows[0])
	current, err := readCurrent(row)
	if err != nil || row == nil || current.Revision == 0 {
		return controller.ErrOutcomeUnknown
	}
	target := keysFor(s.root, controller.AtomicCommit{TenantID: scope.TenantID, ResourceID: resource}, current.Revision, current.WorkID)
	rows, err = s.readAuthorizedWorkRanges(ctx, scope, keys, nil, []clientv3.Op{clientv3.OpGet(target.version, clientv3.WithRev(rev))})
	if err != nil {
		return err
	}
	row = oneWorkListRow(rows[0])
	var version versionRecord
	if !immutableKV(row) || decode(row.Value, &version) != nil || version.TenantID != scope.TenantID ||
		version.ResourceID != resource || version.Revision != current.Revision || version.Digest != current.Digest || digestBytes(version.Content) != current.Digest {
		return controller.ErrOutcomeUnknown
	}
	binding, err := compiler.ParseRoleBindingIntent(scope.TenantID, version.Content)
	if err != nil || domain.RoleBindingResourceID(binding.Subject) != resource {
		return controller.ErrOutcomeUnknown
	}
	if binding.Managed && binding.Policy != nil {
		return visit(binding.Subject, *binding.Policy)
	}
	return nil
}

func (s *Store) checkPolicyWorkspaceReference(ctx context.Context, scope controller.AtomicCommit, keys commitKeys, rev int64, key string,
	visit func(domain.RoleBindingSubject, domain.RoleBindingPolicy) error) error {
	if !strings.HasSuffix(key, "/device-policy") {
		return nil
	}
	rows, err := s.readAuthorizedWorkRanges(ctx, scope, keys, nil, []clientv3.Op{clientv3.OpGet(key, clientv3.WithRev(rev))})
	if err != nil {
		return err
	}
	workspace, err := decodeDevicePolicyWorkspaceRecord(oneWorkListRow(rows[0]))
	if err != nil || workspace.Scope.TenantID != scope.TenantID || devicePolicyWorkspaceKey(s.root, workspace.Scope) != key {
		return controller.ErrOutcomeUnknown
	}
	for _, role := range workspace.Roles {
		if role.Intent.Managed && role.Intent.Policy != nil {
			if err := visit(role.Intent.Subject, *role.Intent.Policy); err != nil {
				return err
			}
		}
	}
	return nil
}
