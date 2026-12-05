package etcd

import (
	"bytes"
	"encoding/json"
	"math"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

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
