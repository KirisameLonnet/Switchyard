package etcd

import (
	"context"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

func (s *Store) lookupRoutedStageProgress(ctx context.Context, keys commitKeys, request controller.AtomicCommit,
	publication, current *mvccpb.KeyValue, work workRecord, artifact []byte, localContinuation bool,
) ([]domain.RoutedStageStatus, error) {
	var steps []compiler.StagedRouteStep
	var err error
	if localContinuation {
		local, verifyErr := compiler.VerifyPFContinuationLocalRelease(artifact, work.TenantID, work.ResourceID, work.PlanHash)
		if verifyErr != nil {
			return nil, verifyErr
		}
		for _, phase := range []domain.NativeStage{domain.PrepareEgress, domain.PrepareReturn, domain.ProtectIngress, domain.ActivateIngress} {
			op, err := compiler.PFContinuationOperation(local.Projection, phase)
			if err != nil {
				return nil, err
			}
			steps = append(steps, op.Local)
		}
	} else {
		steps, err = compiler.StagedRouteReleaseSteps(artifact, work.TenantID, work.PlanHash)
	}
	if err != nil || len(steps) > 128 {
		return nil, nil
	}
	conditions := append(s.authConditions(keys, request.AuthorizationFence),
		recordCondition(releaseKey(keys), publication), recordCondition(keys.current, current))
	indexes := make(map[domain.NodeRecoveryScope]int)
	var assignments []clientv3.Op
	for _, step := range steps {
		scope := step.Identity(work.TenantID).Scope
		if _, known := indexes[scope]; !known {
			indexes[scope] = len(assignments)
			assignments = append(assignments, clientv3.OpGet(routeStageAssignmentKey(s.root, scope)))
		}
	}
	rows, err := s.readRoutedWorkState(ctx, keys, request, conditions, assignments)
	if err != nil {
		return nil, err
	}
	var continuationRecord stagedRouteAssignment
	var continuationKey string
	var continuationRow *mvccpb.KeyValue
	if localContinuation {
		scope := steps[0].Identity(work.TenantID).Scope
		continuationKey = pfContinuationIntentHistory(s.root, scope, work.WorkID)
		history, err := s.readRoutedWorkState(ctx, keys, request, conditions, []clientv3.Op{clientv3.OpGet(continuationKey)})
		if err != nil {
			return nil, err
		}
		continuationRow = history[0]
		if !immutableKV(continuationRow) || continuationRow.ModRevision != publication.CreateRevision {
			return nil, nil
		}
		intent, err := decodePFContinuationIntent(continuationRow.Value, scope)
		if err != nil {
			return nil, nil
		}
		continuationRecord = intent.Assignment
	}
	matches := func(release domain.RouteStageRelease) bool {
		return release.ResourceID == work.ResourceID && release.WorkID == work.WorkID && release.Revision == work.Revision &&
			release.PlanHash == work.PlanHash && release.ArtifactDigest == work.ArtifactDigest
	}
	out := make([]domain.RoutedStageStatus, len(steps))
	now := time.Now()
	// Bound transaction size while pinning the release and every assignment
	// used by that batch. Only exact durable, signed receipts count as done.
	for i := 0; i < len(steps); i += 16 {
		end := min(i+16, len(steps))
		batch := append([]clientv3.Cmp(nil), conditions...)
		ops := make([]clientv3.Op, 0, (end-i)*2)
		type observation struct {
			index, ready, failure, waiting int
			id                             domain.RouteStageIdentity
			assignment                     domain.RouteStageAssignment
		}
		var readings []observation
		pinned := make(map[domain.NodeRecoveryScope]bool)
		for index, step := range steps[i:end] {
			index += i
			id := step.Identity(work.TenantID)
			scope := id.Scope
			out[index] = domain.RoutedStageStatus{NodeID: scope.NodeID, NamespaceID: scope.NamespaceID, Stage: id.Stage, State: "waiting"}
			row := rows[indexes[scope]]
			record := continuationRecord
			release := record.Assignment.PFContinuation.LocalRelease
			assignmentKey := continuationKey
			if localContinuation {
				row = continuationRow
			} else {
				if row == nil {
					continue
				}
				var parseErr error
				record, parseErr = s.readStagedRouteAssignment(row, scope)
				if parseErr != nil {
					out[index].State = "unknown"
					continue
				}
				assignmentKey = routeStageAssignmentKey(s.root, scope)
				release = record.Assignment.Release
			}
			if !matches(release) {
				continue
			}
			if !pinned[scope] {
				batch = append(batch, recordCondition(assignmentKey, row))
				pinned[scope] = true
			}
			read := observation{index: index, ready: len(ops), failure: -1, waiting: -1, id: id, assignment: record.Assignment}
			ops = append(ops, clientv3.OpGet(routeStageReadyKey(s.root, id, record.Assignment.Fence)),
				clientv3.OpGet(routeStagePermitKey(s.root, id)))
			if id.Stage == domain.ActivateIngress && (id.Platform == string(compiler.RoutePlatformOPNsense) || id.Platform == string(compiler.RoutePlatformOpenWrt)) {
				read.failure = len(ops)
				read.waiting = len(ops) + 1
				ops = append(ops, clientv3.OpGet(routeStageFailureKey(s.root, id, record.Assignment.Fence)),
					clientv3.OpGet(routeStageWaitingKey(s.root, id, record.Assignment.Fence)))
			}
			readings = append(readings, read)
		}
		if len(ops) == 0 {
			continue
		}
		state, err := s.readRoutedWorkState(ctx, keys, request, batch, ops)
		if err != nil {
			return nil, err
		}
		var histories []clientv3.Op
		var confirmed []observation
		for _, read := range readings {
			entry := &out[read.index]
			ready, active := state[read.ready], state[read.ready+1]
			if ready != nil {
				proof, valid := readSignedRouteStage(ready, s.writer.head)
				permit := proof.Receipt.Permit
				entry.State = "unknown"
				if valid && permit.Target == read.id && permit.Assignment == read.assignment {
					confirmed = append(confirmed, read)
					batch = append(batch, recordCondition(routeStageReadyKey(s.root, read.id, read.assignment.Fence), ready))
					histories = append(histories, clientv3.OpGet(routeStageReceiptKey(s.root, read.id.Scope, permit.OperationID)))
					entry.ObservedAt = proof.Receipt.ObservedAt
				}
			} else if active != nil {
				record, valid := readRouteStageRecord(active, s.writer.head)
				if valid && record.Permit.Target == read.id && record.Permit.Assignment == read.assignment {
					entry.State = "unknown"
					if record.Permit.ValidAt(now) {
						entry.State = "running"
					}
					if read.failure >= 0 {
						failure, valid := readRouteStageFailure(state[read.failure], s.writer.head)
						receipt := failure.Receipt
						if valid && receipt.Permit.Target == read.id && receipt.Permit.Assignment == read.assignment &&
							receipt.Permit.AttemptFence <= record.Permit.AttemptFence {
							projectRoutedStageFailure(entry, receipt, record.Permit)
						}
					}
				}
			}
			if ready == nil && entry.State != "running" && read.waiting >= 0 {
				row := state[read.waiting]
				if durableAuthRecord(row, 96) && domain.RouteStageWaitingMessage(string(row.Value)) != "" {
					entry.WaitingCode = string(row.Value)
					if entry.State != "failed" {
						entry.State = "waiting"
					}
				}
			}
		}
		if len(histories) > 0 {
			history, err := s.readRoutedWorkState(ctx, keys, request, batch, histories)
			if err != nil {
				return nil, err
			}
			for index, read := range confirmed {
				entry := &out[read.index]
				if sameDurableAssignment(state[read.ready], history[index]) {
					entry.State = "confirmed"
				} else {
					entry.ObservedAt = ""
				}
			}
		}
	}
	return out, nil
}

func projectRoutedStageFailure(entry *domain.RoutedStageStatus, failure domain.RouteStageReceipt, current domain.RouteStagePermit) {
	entry.FailureCode = failure.FailureCode
	entry.FailureSummary = failure.FailureSummary
	entry.FailureAt = failure.ObservedAt
	if failure.Permit.Equal(current) {
		entry.State = "failed"
	}
}
