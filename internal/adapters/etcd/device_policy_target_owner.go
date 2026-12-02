package etcd

import (
	"context"
	"encoding/json"
	"math"
	"strings"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

type devicePolicyTargetOwner struct {
	Scope       domain.NodeRecoveryScope `json:"scope"`
	ResourceID  string                   `json:"resourceId"`
	ProofDigest string                   `json:"proofSha256"`
	InputDigest string                   `json:"inputSha256"`
}

func decodeDevicePolicyTargetOwner(row *mvccpb.KeyValue, scope domain.NodeRecoveryScope) (devicePolicyTargetOwner, bool) {
	var out devicePolicyTargetOwner
	ok := durableAuthRecord(row, 2<<10) && immutableKV(row) && decode(row.Value, &out) == nil && out.Scope == scope &&
		domain.ValidPolicyPackageScope(scope.TenantID, out.ResourceID) && validDigest(out.ProofDigest) && validDigest(out.InputDigest)
	return out, ok
}

func (s *Store) pinUnusedDevicePolicyTarget(ctx context.Context, r controller.AtomicCommit, scope domain.NodeRecoveryScope) ([]clientv3.Cmp, error) {
	keys := keysFor(s.root, r, 0, "")
	tenantPrefix := s.root + "/tenants/" + component(scope.TenantID)
	resourcePrefix := tenantPrefix + "/resources/"
	workPrefix := tenantPrefix + "/work/"
	nodePrefix := tenantPrefix + "/nodes/" + component(scope.NodeID) + "/"
	prefixes := []string{resourcePrefix, workPrefix, nodePrefix}
	nodeKey := devicePolicyTargetNodeKey(s.root, scope)
	reply, err := s.txn(ctx).If(s.authConditions(keys, r.AuthorizationFence)...).Then(
		clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch), catalogRangeRead(resourcePrefix), catalogRangeRead(workPrefix),
		clientv3.OpGet(nodePrefix, clientv3.WithPrefix(), clientv3.WithKeysOnly(), clientv3.WithLimit(maxInventoryCatalogRecords+1)), clientv3.OpGet(nodeKey),
	).Commit()
	if err != nil || reply == nil || reply.Header == nil || reply.Header.Revision <= 0 || reply.Header.Revision == math.MaxInt64 {
		return nil, controller.ErrOutcomeUnknown
	}
	if !reply.Succeeded {
		return nil, controller.ErrAuthorizationChanged
	}
	if len(reply.Responses) != 6 {
		return nil, controller.ErrOutcomeUnknown
	}
	auth, err := transactionReads(reply.Responses[:2], 2)
	if err != nil || !validFence(auth[0], auth[1], r) {
		return nil, controller.ErrAuthorizationChanged
	}
	owner, err := transactionReads(reply.Responses[5:], 1)
	if err != nil {
		return nil, controller.ErrOutcomeUnknown
	}
	if owner[0] != nil {
		return nil, ErrDevicePolicyTargetOccupied
	}
	var total int
	resources, err := catalogRangeRows(reply.Responses[2].GetResponseRange(), &total)
	if err != nil {
		return nil, err
	}
	exactPrefix := resourcePrefix + component(r.ResourceID) + "/"
	for path, row := range resources {
		if suffix, same := strings.CutPrefix(path, exactPrefix); same {
			switch {
			case suffix == "current", suffix == "identity", strings.HasPrefix(suffix, "versions/"), strings.HasPrefix(suffix, "work-index/"),
				strings.HasPrefix(suffix, "current-compilation-inputs"), suffix == "current-device-policy-owner", suffix == "current-device-policy-target":
				return nil, ErrDevicePolicyTargetOccupied
			}
		}
		if !strings.HasSuffix(path, "/current-compilation-inputs") {
			continue
		}
		resource, target, verified := compiledResourceReferencesNode(s.root, strings.TrimPrefix(path, resourcePrefix), row, scope)
		if !verified || resource == "" {
			return nil, controller.ErrOutcomeUnknown
		}
		if target {
			return nil, ErrDevicePolicyTargetOccupied
		}
	}
	works, err := catalogRangeRows(reply.Responses[3].GetResponseRange(), &total)
	if err != nil {
		return nil, err
	}
	for path, row := range works {
		if !strings.HasSuffix(path, "-release") {
			continue
		}
		var release releaseRecord
		if !immutableKV(row) || decode(row.Value, &release) != nil || release.TenantID != scope.TenantID || release.ResourceID == "" {
			return nil, controller.ErrOutcomeUnknown
		}
		if release.ResourceID == r.ResourceID {
			return nil, ErrDevicePolicyTargetOccupied
		}
		raw, ok := s.releaseBytes(ctx, release)
		if !ok {
			return nil, controller.ErrOutcomeUnknown
		}
		target, valid := nodeReferenceJSON(raw, scope.NodeID)
		if !valid {
			return nil, controller.ErrOutcomeUnknown
		}
		if target {
			return nil, ErrDevicePolicyTargetOccupied
		}
	}
	nodes := reply.Responses[4].GetResponseRange()
	if nodes == nil || nodes.More || len(nodes.Kvs) > maxInventoryCatalogRecords {
		return nil, controller.ErrOutcomeUnknown
	}
	for _, node := range nodes.Kvs {
		key, scoped := strings.CutPrefix(string(node.Key), nodePrefix)
		if !scoped || !nodeInventoryHistory(key) {
			return nil, ErrDevicePolicyTargetOccupied
		}
	}
	guards := []clientv3.Cmp{recordCondition(nodeKey, nil)}
	for _, prefix := range prefixes {
		guards = append(guards, clientv3.Compare(clientv3.ModRevision(prefix), "<", reply.Header.Revision+1).WithPrefix())
	}
	return guards, nil
}

func (s *Store) pinDevicePolicyTargetOwner(ctx context.Context, r controller.AtomicCommit, scope domain.NodeRecoveryScope) ([]clientv3.Cmp, bool, error) {
	keys := keysFor(s.root, r, 0, "")
	nodeKey, sealKey := devicePolicyTargetNodeKey(s.root, scope), devicePolicyTargetSealKey(keys)
	rows, err := s.readAuthorizedWorkRanges(ctx, r, keys, nil, []clientv3.Op{clientv3.OpGet(nodeKey), clientv3.OpGet(sealKey)})
	if err != nil {
		return nil, false, err
	}
	node, seal := oneWorkListRow(rows[0]), oneWorkListRow(rows[1])
	pins := []clientv3.Cmp{recordCondition(nodeKey, node), recordCondition(sealKey, seal)}
	if node == nil && seal == nil {
		return pins, true, nil
	}
	record, valid := decodeDevicePolicyTargetOwner(node, scope)
	if !valid {
		return nil, false, controller.ErrOutcomeUnknown
	}
	if record.ResourceID != r.ResourceID {
		return pins, false, nil
	}
	if !sameDurableAssignment(node, seal) {
		return nil, false, controller.ErrOutcomeUnknown
	}
	historical := inputGenerationKey(inputsKey(keys), 1)
	proofRows, err := s.readAuthorizedWorkRanges(ctx, r, keys, pins, []clientv3.Op{clientv3.OpGet(historical)})
	if err != nil {
		return nil, false, err
	}
	input := oneWorkListRow(proofRows[0])
	if !immutableKV(input) || input.ModRevision != node.ModRevision || record.InputDigest != digestBytes(input.Value) {
		return nil, false, controller.ErrOutcomeUnknown
	}
	return append(pins, recordCondition(historical, input)), true, nil
}

// A read-only registration reserves the native target. Any later compiler
// artifact mentioning it must belong to that same resource. Other native
// publication paths still use their usual node-specific installation checks.
func (s *Store) guardDevicePolicyTargetsInRelease(ctx context.Context, request controller.AtomicCommit, inputs domain.CompilationInputs, artifact []byte) ([]clientv3.Cmp, error) {
	if scope, known := compiler.PolicyPreparationScope(inputs); known {
		guards, matches, err := s.pinDevicePolicyTargetOwner(ctx, request, scope)
		if err == nil && !matches {
			err = ErrDevicePolicyTargetOccupied
		}
		return guards, err
	}
	keys := keysFor(s.root, request, 0, "")
	prefix := devicePolicyTargetNodesPrefix(s.root, request.TenantID)
	reply, err := s.txn(ctx).If(s.authConditions(keys, request.AuthorizationFence)...).Then(
		clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch), catalogRangeRead(prefix),
	).Commit()
	if err != nil || reply == nil || reply.Header == nil || reply.Header.Revision <= 0 || reply.Header.Revision == math.MaxInt64 {
		return nil, controller.ErrOutcomeUnknown
	}
	if !reply.Succeeded {
		return nil, controller.ErrAuthorizationChanged
	}
	if len(reply.Responses) != 3 {
		return nil, controller.ErrOutcomeUnknown
	}
	auth, err := transactionReads(reply.Responses[:2], 2)
	if err != nil || !validFence(auth[0], auth[1], request) {
		return nil, controller.ErrAuthorizationChanged
	}
	var total int
	owners, err := catalogRangeRows(reply.Responses[2].GetResponseRange(), &total)
	if err != nil {
		return nil, err
	}
	if len(owners) != 0 {
		var decoded any
		if json.Unmarshal(artifact, &decoded) != nil {
			return nil, controller.ErrOutcomeUnknown
		}
		scopes := map[domain.NodeRecoveryScope]bool{}
		collectReleaseTargetScopes(decoded, request.TenantID, scopes)
		for path, row := range owners {
			var owner devicePolicyTargetOwner
			if decode(row.Value, &owner) != nil || owner.Scope.TenantID != request.TenantID || devicePolicyTargetNodeKey(s.root, owner.Scope) != path {
				return nil, controller.ErrOutcomeUnknown
			}
			if _, verified := decodeDevicePolicyTargetOwner(row, owner.Scope); !verified {
				return nil, controller.ErrOutcomeUnknown
			}
			if owner.ResourceID != request.ResourceID && scopes[owner.Scope] {
				return nil, ErrDevicePolicyTargetOccupied
			}
		}
	}
	return []clientv3.Cmp{clientv3.Compare(clientv3.ModRevision(prefix), "<", reply.Header.Revision+1).WithPrefix()}, nil
}

// Every native program carries its execution node and namespace together.
// Collect exact pairs without mistaking asymmetric path references for
// permission to deploy a separate program on that node.
func collectReleaseTargetScopes(value any, tenant string, scopes map[domain.NodeRecoveryScope]bool) {
	switch current := value.(type) {
	case map[string]any:
		var node, namespace string
		for key, field := range current {
			switch strings.ReplaceAll(strings.ToLower(key), "_", "") {
			case "nodeid":
				node, _ = field.(string)
			case "namespaceid":
				namespace, _ = field.(string)
			}
			collectReleaseTargetScopes(field, tenant, scopes)
		}
		if sandboxNodeID(node) && sandboxNodeID(namespace) {
			scopes[domain.NodeRecoveryScope{TenantID: tenant, NodeID: node, NamespaceID: namespace}] = true
		}
	case []any:
		for _, field := range current {
			collectReleaseTargetScopes(field, tenant, scopes)
		}
	}
}
