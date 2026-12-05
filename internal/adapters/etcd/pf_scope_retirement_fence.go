package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

const pfScopeRetirementSuffix = "/route-stages/retirement"

type pfScopeRetirementMarker struct {
	Scope           domain.NodeRecoveryScope `json:"scope"`
	Authority       domain.IdentityAuthority `json:"authority"`
	AssignmentFence uint64                   `json:"assignmentFence"`
	RetiredFence    uint64                   `json:"retiredFence"`
	WorkID          string                   `json:"workId"`
	RetiredAt       time.Time                `json:"retiredAt"`
}

func readPFScopeRetirementMarker(row *mvccpb.KeyValue, root string, authority domain.IdentityAuthority) (pfScopeRetirementMarker, error) {
	var marker pfScopeRetirementMarker
	if !durableAuthRecord(row, 4096) || !immutableKV(row) || !decodeCanonicalPFRetirement(row.Value, &marker) ||
		!domain.ValidNodeRetirementScope(marker.Scope) || string(row.Key) != pfScopeRetirementKey(root, marker.Scope) ||
		marker.Authority != authority || marker.AssignmentFence == 0 || marker.AssignmentFence == math.MaxUint64 ||
		marker.RetiredFence != marker.AssignmentFence+1 || !sandboxNodeID(marker.WorkID) || marker.RetiredAt.IsZero() {
		return pfScopeRetirementMarker{}, ErrNodeRecovery
	}
	return marker, nil
}

// Retirement records carry time.Time and netip.Prefix values that encode as
// JSON strings. Exact re-encoding also rejects unknown and duplicate fields.
func decodeCanonicalPFRetirement(raw []byte, result any) bool {
	if json.Unmarshal(raw, result) != nil {
		return false
	}
	canonical, err := json.Marshal(result)
	return err == nil && bytes.Equal(raw, canonical)
}

func pfScopeRetirementKey(root string, scope domain.NodeRecoveryScope) string {
	return routeStageScopeKey(root, scope) + "/retirement"
}

// The absence check belongs in the final authorization transaction. Keeping
// the assignment and its original receipts readable does not keep it active.
func pfScopeNotRetired(root string, scope domain.NodeRecoveryScope) clientv3.Cmp {
	return recordCondition(pfScopeRetirementKey(root, scope), nil)
}

// CheckDevicePolicyScopeRetirement reports a permanent retirement before the
// browser has to read observations from the now-revoked enrollment. The caller
// has resolved the exact scope from an authorized registered subject.
func (s *Store) CheckDevicePolicyScopeRetirement(ctx context.Context, scope domain.NodeRecoveryScope, use domain.AuthUseRequest, fence domain.AuthFencePreconditions) error {
	roleRead := use.Operation == domain.AuthOperationIntentRead && domain.IsRoleBindingResourceID(use.ResourceID)
	tenantManage := use.Operation == domain.AuthOperationTenantManage && use.ResourceID == scope.TenantID
	if !domain.ValidNodeRetirementScope(scope) || scope.TenantID != use.TenantID || !roleRead && !tenantManage {
		return controller.ErrInvalidRequest
	}
	request := controller.AtomicCommit{TenantID: scope.TenantID, ResourceID: use.ResourceID, ActorID: use.ActorID, AuthorizationFence: fence}
	markerKey := pfScopeRetirementKey(s.root, scope)
	rows, err := s.readAuthorizedWorkRanges(ctx, request, keysFor(s.root, request, 0, ""), nil, []clientv3.Op{clientv3.OpGet(markerKey)})
	if err != nil {
		return err
	}
	marker := oneWorkListRow(rows[0])
	if marker == nil {
		return nil
	}
	if _, err := readPFScopeRetirementMarker(marker, s.root, s.IdentityAuthority()); err != nil {
		return controller.ErrOutcomeUnknown
	}
	return publicPFContinuationError(domain.ErrPFContinuationScopeRetired)
}
