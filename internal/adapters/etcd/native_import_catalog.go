package etcd

import (
	"context"
	"encoding/json"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

// LookupNativeImportCapabilities strengthens the ordinary egress catalogue's
// view with native keys needed to translate a configuration. Callers supply
// the already authorized exact inventory.list-egresses fence.
func (s *Store) LookupNativeImportCapabilities(ctx context.Context, scope domain.NodeRecoveryScope, resource, actor string, fence domain.AuthFencePreconditions) (compiler.NativeImportCapabilitySet, error) {
	var empty compiler.NativeImportCapabilitySet
	query := domain.InventoryCatalogQuery{Kind: domain.InventoryCatalogEgresses, TenantID: scope.TenantID, ResourceID: resource}
	catalog, err := s.ListInventoryCatalog(ctx, query, actor, fence)
	if err != nil {
		return empty, err
	}
	if !catalog.Complete {
		return empty, controller.ErrIntentNotFound
	}
	request := controller.AtomicCommit{TenantID: scope.TenantID, ResourceID: resource, ActorID: actor,
		AuthorizationFence: fence, EgressInputReadFence: fence}
	target := domain.EgressTargetIntent{Input: domain.EgressInputReference{ResourceID: resource, Generation: catalog.InputGeneration, Digest: catalog.InputDigest}}
	input, conditions, err := s.readEgressTargetInput(ctx, request, target)
	if err != nil {
		return empty, err
	}
	keys := keysFor(s.root, request, 0, "")
	if nativeScope, ok := compiler.PolicyPreparationScope(input); ok && nativeScope == scope {
		// A device-policy publication may only contain the currently used
		// sources and paths. Import needs the original owned capability budget.
		template, _, pins, err := s.readDeviceEgressCatalogTemplate(ctx, request, keys, input, catalog.InputDigest, conditions)
		if err != nil {
			return empty, err
		}
		input = template
		conditions = append(conditions, pins...)
	}
	check, err := s.txn(ctx).If(uniqueDevicePolicyGuards(conditions)...).Then(clientv3.OpGet(inputsKey(keys), clientv3.WithKeysOnly())).Commit()
	if err != nil {
		return empty, controller.ErrOutcomeUnknown
	}
	if !check.Succeeded {
		return empty, controller.ErrAuthorizationChanged
	}
	seed, _ := json.Marshal(map[string]any{"schemaVersion": compiler.IntentSnapshotSchemaVersion, "tenantId": scope.TenantID,
		"defaultAction": map[string]string{"kind": "block"}, "rules": []string{}, "addressGroups": []string{}})
	version, snapshots, err := releaseSnapshots(input, 1, seed)
	if err != nil {
		return empty, err
	}
	return compiler.ProjectNativeImportCapabilities(scope, version, snapshots)
}
