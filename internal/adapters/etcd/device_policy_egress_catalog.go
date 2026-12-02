package etcd

import (
	"context"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

// The device editor can choose a verified egress that its last deployment
// did not use. Keep this query separate from frozen current-input selectors.
func (s *Store) readDeviceEgressCatalogTemplate(ctx context.Context, request controller.AtomicCommit, keys commitKeys,
	active domain.CompilationInputs, activeDigest string, activePins []clientv3.Cmp) (domain.CompilationInputs, string, []clientv3.Cmp, error) {
	var empty domain.CompilationInputs
	scope, ok := compiler.PolicyPreparationScope(active)
	if !ok {
		return empty, "", nil, devicePolicyUnavailable("node has no verified native deployment template")
	}
	ownerPins, matches, err := s.pinDevicePolicyTargetOwner(ctx, request, scope)
	if err != nil {
		return empty, "", nil, err
	}
	if !matches {
		return empty, "", nil, ErrDevicePolicyTargetOccupied
	}
	state, err := s.readAuthorityScope(ctx, request, keys, nil, false)
	if err != nil {
		return empty, "", nil, err
	}
	if state.current.Revision > 0 && (!state.currentPublished || !s.devicePolicyMatchesActivePublication(ctx, request, state, active)) {
		return empty, "", nil, devicePolicyUnavailable("registered inputs no longer match the current native publication")
	}
	workspaceKey, ownerKey := devicePolicyWorkspaceKey(s.root, scope), devicePolicyOwnerKey(keys)
	workspace, _, rows, err := s.readDevicePolicyWorkspace(ctx, request, keys, workspaceKey, ownerKey, state)
	if err != nil {
		return empty, "", nil, err
	}
	pins := append(ownerPins, scopeConditions(keys, state)...)
	pins = append(pins, recordCondition(workspaceKey, rows[0]), recordCondition(ownerKey, rows[1]))
	if workspace.Revision == 0 {
		return active, activeDigest, pins, nil
	}
	key := inputGenerationKey(inputsKey(keys), workspace.TemplateGeneration)
	read, err := s.readAuthorizedWorkRanges(ctx, request, keys, append(activePins, pins...), []clientv3.Op{clientv3.OpGet(key)})
	if err != nil {
		return empty, "", nil, err
	}
	row := oneWorkListRow(read[0])
	if !immutableKV(row) || digestBytes(row.Value) != workspace.TemplateDigest {
		return empty, "", nil, controller.ErrOutcomeUnknown
	}
	template, err := decodeCompilationInputs(row, request.TenantID, request.ResourceID)
	verifiedScope, supported := compiler.PolicyPreparationScope(template)
	if err != nil || !supported || verifiedScope != scope || template.Generation != workspace.TemplateGeneration {
		return empty, "", nil, controller.ErrOutcomeUnknown
	}
	return template, workspace.TemplateDigest, append(pins, recordCondition(key, row)), nil
}
