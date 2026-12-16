package etcd

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
)

const egressSwitchPlanWindow = 5

var errEgressSwitchPlanIndex = errors.New("invalid egress switch plan index")

type egressSwitchPlanPublication struct {
	PlanHash        string `json:"planHash"`
	OperationID     string `json:"operationId"`
	ScopedOperation bool   `json:"scopedOperation,omitempty"`
}

func egressSwitchPlanIndexKey(currentKey string) string {
	return currentKey + "-egress-plan-index"
}

func egressSwitchPlanRef(p domain.RoutedPlanPermit) egressSwitchPlanPublication {
	return egressSwitchPlanPublication{
		PlanHash: p.PlanHash, OperationID: p.OperationID, ScopedOperation: p.ScopedOperation,
	}
}

// routedPlanPublications validates the newest-first node index. A pre-index
// assignment contributes its current plan when the next publication seeds it.
func routedPlanPublications(row *mvccpb.KeyValue, current *routedRecord) ([]egressSwitchPlanPublication, error) {
	if row == nil {
		if current == nil {
			return nil, nil
		}
		return []egressSwitchPlanPublication{egressSwitchPlanRef(current.Permit)}, nil
	}
	var index []egressSwitchPlanPublication
	if !durableAuthRecord(row, maxRoutedReceipt) || !canonicalEgressSwitchRecord(row.Value, &index) ||
		len(index) == 0 || len(index) > egressSwitchPlanWindow ||
		current == nil || index[0] != egressSwitchPlanRef(current.Permit) {
		return nil, errEgressSwitchPlanIndex
	}
	seen := make(map[string]bool, len(index))
	for _, ref := range index {
		if !validDigest(ref.PlanHash) || !sandboxNodeID(ref.OperationID) || seen[ref.PlanHash] {
			return nil, errEgressSwitchPlanIndex
		}
		seen[ref.PlanHash] = true
	}
	return index, nil
}

// routedEgressPlanIndexWrites is committed with the current routed assignment
// and operation proof, so failed and repeated writes cannot reorder history.
func routedEgressPlanIndexWrites(root, currentKey string, row *mvccpb.KeyValue, current *routedRecord,
	permit domain.RoutedPlanPermit,
) ([]clientv3.Op, error) {
	index, err := routedPlanPublications(row, current)
	if err != nil {
		return nil, err
	}
	index = slices.DeleteFunc(index, func(prior egressSwitchPlanPublication) bool {
		return prior.PlanHash == permit.PlanHash
	})
	index = append([]egressSwitchPlanPublication{egressSwitchPlanRef(permit)}, index...)
	raw, err := json.Marshal(index[:min(len(index), egressSwitchPlanWindow)])
	if err != nil {
		return nil, err
	}
	ops := []clientv3.Op{clientv3.OpPut(egressSwitchPlanIndexKey(currentKey), string(raw))}
	if len(index) > egressSwitchPlanWindow {
		// No new directive can target an evicted publication. If a receipt
		// races with eviction, its pending compare must still succeed.
		scope, evicted := permit.RecoveryScope(), index[egressSwitchPlanWindow].PlanHash
		ops = append(ops,
			clientv3.OpDelete(egressSwitchDirectivePendingPrefix(root, scope, evicted), clientv3.WithPrefix()),
			clientv3.OpDelete(egressSwitchDirectiveReceiptPrefix(root, scope, evicted), clientv3.WithPrefix()),
		)
	}
	return ops, nil
}

func (s *Store) readEgressSwitchPlanWindow(ctx context.Context, scope domain.NodeRecoveryScope) (map[string]domain.LinuxRoutedProgram, error) {
	plans := make(map[string]domain.LinuxRoutedProgram, egressSwitchPlanWindow)
	currentKey, _ := routedKeys(s.root, scope.TenantID, scope.NodeID, scope.NamespaceID, "")
	reply, err := s.txn(ctx).Then(clientv3.OpGet(currentKey), clientv3.OpGet(egressSwitchPlanIndexKey(currentKey))).Commit()
	if err != nil {
		return nil, err
	}
	rows, err := transactionReads(reply.Responses, 2)
	if err != nil {
		return nil, err
	}
	if rows[0] == nil && rows[1] == nil {
		return plans, nil
	}
	current, ok := decodeRoutedRecord(rows[0], scope.TenantID, scope.NodeID, scope.NamespaceID)
	if !ok {
		return nil, errEgressSwitchPlanIndex
	}
	index, err := routedPlanPublications(rows[1], &current)
	if err != nil {
		return nil, err
	}
	plans[current.Permit.PlanHash] = current.Artifact.Plan.Program
	ops := make([]clientv3.Op, 0, len(index)-1)
	for _, ref := range index[1:] {
		_, key := routedAssignmentKeys(s.root, domain.RoutedPlanPermit{
			TenantID: scope.TenantID, NodeID: scope.NodeID, NamespaceID: scope.NamespaceID,
			OperationID: ref.OperationID, ScopedOperation: ref.ScopedOperation,
		})
		ops = append(ops, clientv3.OpGet(key))
	}
	if len(ops) == 0 {
		return plans, nil
	}
	history, err := s.txn(ctx).Then(ops...).Commit()
	if err != nil {
		return nil, err
	}
	prior, err := transactionReads(history.Responses, len(ops))
	if err != nil {
		return nil, err
	}
	for pos, ref := range index[1:] {
		record, ok := decodeRoutedRecord(prior[pos], scope.TenantID, scope.NodeID, scope.NamespaceID)
		if !ok || !immutableKV(prior[pos]) || egressSwitchPlanRef(record.Permit) != ref {
			return nil, errEgressSwitchPlanIndex
		}
		plans[ref.PlanHash] = record.Artifact.Plan.Program
	}
	return plans, nil
}
