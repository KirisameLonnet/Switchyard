package etcd

import (
	"context"
	"encoding/json"
	"math"
	"slices"
	"strings"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

func (s *Store) nodeRetirementReferences(ctx context.Context, node domain.NodeRecoveryScope, auth controller.AtomicCommit, keys commitKeys) ([]domain.NodeRetirementBlocker, []clientv3.Cmp, error) {
	tenant := s.root + "/tenants/" + component(node.TenantID)
	prefixes := []string{
		tenant + "/nodes/" + component(node.NodeID) + "/", tenant + "/inventory/ingress-subjects/", tenant + "/resources/",
		tenant + "/work/", tenant + "/policy-packages/", tenant + "/routed-operations/", tenant + "/routed-receipts/", tenant + "/block-operations/",
	}
	reads := []clientv3.Op{clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch)}
	reads = append(reads, clientv3.OpGet(prefixes[0], clientv3.WithPrefix(), clientv3.WithKeysOnly(), clientv3.WithLimit(maxInventoryCatalogRecords+1)))
	for _, prefix := range prefixes[1:] {
		reads = append(reads, catalogRangeRead(prefix))
	}
	response, err := s.txn(ctx).If(s.authConditions(keys, auth.AuthorizationFence)...).Then(reads...).Commit()
	if err != nil || response == nil {
		return nil, nil, controller.ErrOutcomeUnknown
	}
	if !response.Succeeded {
		return nil, nil, controller.ErrAuthorizationChanged
	}
	if response.Header == nil || response.Header.Revision <= 0 || response.Header.Revision == math.MaxInt64 || len(response.Responses) != len(reads) {
		return nil, nil, controller.ErrOutcomeUnknown
	}
	fence, err := transactionReads(response.Responses[:2], 2)
	if err != nil || !validFence(fence[0], fence[1], auth) {
		return nil, nil, controller.ErrAuthorizationUnknown
	}
	unverified := func() ([]domain.NodeRetirementBlocker, []clientv3.Cmp, error) {
		return []domain.NodeRetirementBlocker{{Reason: "references-unverified", Count: 1}}, nil, nil
	}
	var history uint32
	var roles []string
	var size int
	resources := map[string]bool{}
	for i, prefix := range prefixes {
		rows := response.Responses[i+2].GetResponseRange()
		if rows == nil || rows.More || len(rows.Kvs) > maxInventoryCatalogRecords {
			return unverified()
		}
		for _, row := range rows.Kvs {
			size += len(row.Key) + len(row.Value)
			if size > maxInventoryCatalogBytes {
				return unverified()
			}
			key, scoped := strings.CutPrefix(string(row.Key), prefix)
			if !scoped {
				return unverified()
			}
			switch i {
			case 0:
				// Observation and consent records describe the node. Other
				// node-scoped writes can indicate native rules once installed.
				if !nodeInventoryHistory(key) {
					history++
				}
			case 1:
				if strings.HasSuffix(key, "/registration") {
					var registration ingressSubjectRecord
					if decode(row.Value, &registration) != nil || registration.Version != ingressSubjectVersion || !validIngressSubject(registration.Subject) || registration.Subject.TenantID != node.TenantID {
						return unverified()
					}
					if registration.Subject.NodeID == node.NodeID {
						roles = append(roles, registration.Subject.SubjectID)
					}
				}
			case 2:
				resource, target, ok := compiledResourceReferencesNode(s.root, key, row, node)
				if !ok {
					return unverified()
				}
				if target {
					resources[resource] = true
				}
			case 3:
				if strings.HasSuffix(key, "-release") {
					var release releaseRecord
					if decode(row.Value, &release) != nil || release.TenantID != node.TenantID || release.ResourceID == "" {
						return unverified()
					}
					content, valid := s.releaseBytes(ctx, release)
					if !valid {
						return unverified()
					}
					target, ok := nodeReferenceJSON(content, node.NodeID)
					if !ok {
						return unverified()
					}
					if target {
						resources[release.ResourceID] = true
					}
				}
			case 4:
				if strings.HasSuffix(key, "/draft") || strings.Contains(key, "/draft/revisions/") {
					var draft policyPackageStorage
					if decode(row.Value, &draft) != nil || draft.Record.TenantID != node.TenantID || draft.Record.DraftDigest != digestBytes(draft.Record.Draft) {
						return unverified()
					}
					target, ok := nodeReferenceJSON(draft.Record.Draft, node.NodeID)
					if !ok {
						return unverified()
					}
					if target && !draft.Record.Archived {
						resources[draft.Record.ResourceID] = true
					}
				}
			default:
				target, ok := nodeReferenceJSON(row.Value, node.NodeID)
				if !ok {
					return unverified()
				}
				if target {
					history++
				}
			}
		}
	}
	slices.Sort(roles)
	ids := make([]string, 0, len(resources))
	for id := range resources {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	var blockers []domain.NodeRetirementBlocker
	for _, blocker := range []domain.NodeRetirementBlocker{{Reason: "native-history", Count: history},
		{Reason: "registered-roles", Count: uint32(len(roles)), IDs: roles},
		{Reason: "resource-references", Count: uint32(len(ids)), IDs: ids}} {
		if blocker.Count != 0 {
			blockers = append(blockers, blocker)
		}
	}
	var guards []clientv3.Cmp
	for _, prefix := range prefixes {
		guards = append(guards, clientv3.Compare(clientv3.ModRevision(prefix), "<", response.Header.Revision+1).WithPrefix())
	}
	return blockers, guards, nil
}

func nodeInventoryHistory(key string) bool {
	parts := strings.SplitN(key, "/", 4)
	if len(parts) != 4 || parts[0] != "namespaces" {
		return false
	}
	switch parts[2] {
	case "inventory", "inventory-boot", "interface-confirmations":
		return true
	default:
		return false
	}
}

func compiledResourceReferencesNode(root, path string, row *mvccpb.KeyValue, node domain.NodeRecoveryScope) (string, bool, bool) {
	name, suffix, found := strings.Cut(path, "/")
	resource, valid := canonicalCatalogComponent(name)
	if !found || !valid || resource == "" {
		return "", false, false
	}
	var parts [][]byte
	switch {
	case strings.HasPrefix(suffix, "versions/"):
		var version versionRecord
		if decode(row.Value, &version) != nil || version.TenantID != node.TenantID || version.ResourceID != resource || digestBytes(version.Content) != version.Digest {
			return resource, false, false
		}
		parts = append(parts, version.Content)
	case suffix == "current-compilation-inputs" || strings.HasPrefix(suffix, "current-compilation-inputs/"):
		inputs, err := decodeCompilationInputs(row, node.TenantID, resource)
		if err != nil {
			return resource, false, false
		}
		parts = append(parts, row.Value, inputs.Inventory.Content, inputs.Capabilities.Content)
	case suffix == "current-egress-registration" || strings.HasPrefix(suffix, "current-egress-registration/"):
		if _, ok := decodeEgressRegistration(row, controller.AtomicIntentRead{TenantID: node.TenantID, ResourceID: resource}); !ok {
			return resource, false, false
		}
		parts = append(parts, row.Value)
	case suffix == "current-device-policy-owner":
		return resource, string(row.Value) == digestBytes([]byte(devicePolicyWorkspaceKey(root, node))), validDigest(string(row.Value))
	case strings.HasPrefix(suffix, "current-policy-preparation/jobs/"):
		parts = append(parts, row.Value)
	}
	for _, data := range parts {
		if len(data) == 0 {
			continue
		}
		target, ok := nodeReferenceJSON(data, node.NodeID)
		if target || !ok {
			return resource, target, ok
		}
	}
	return resource, false, true
}

func nodeReferenceJSON(data []byte, node string) (bool, bool) {
	var value any
	if json.Unmarshal(data, &value) != nil {
		return false, false
	}
	return nodeReferenceValue(value, node), true
}

func nodeReferenceValue(value any, node string) bool {
	switch current := value.(type) {
	case map[string]any:
		for key, field := range current {
			property := strings.ReplaceAll(strings.ToLower(key), "_", "")
			if strings.HasSuffix(property, "nodeid") && field == node {
				return true
			}
			if list, ok := field.([]any); ok && strings.HasSuffix(property, "nodeids") {
				for _, id := range list {
					if id == node {
						return true
					}
				}
			}
			if nodeReferenceValue(field, node) {
				return true
			}
		}
	case []any:
		for _, field := range current {
			if nodeReferenceValue(field, node) {
				return true
			}
		}
	}
	return false
}
