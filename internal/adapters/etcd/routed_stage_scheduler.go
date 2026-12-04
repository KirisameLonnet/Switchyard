package etcd

import (
	"context"
	"errors"
	"math"
	"strconv"
	"strings"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

const scheduledRouteStageTTL = 90 * time.Second

func (s *Store) reconcileRouteStages(ctx context.Context, target routedDeploymentTarget, activation compiler.StagedRouteStep) (bool, []string, error) {
	if handled, confirmed, wake, err := s.reconcilePFContinuation(ctx, target, activation); handled {
		return confirmed, wake, err
	}
	work := target.work
	release := domain.RouteStageRelease{ResourceID: work.ResourceID, WorkID: work.WorkID, Revision: work.Revision,
		InputGeneration: target.inputGeneration, PlanHash: work.PlanHash, ArtifactDigest: work.ArtifactDigest}
	assigned, err := s.AssignRouteStages(ctx, activation.Identity(work.TenantID).Scope, string(activation.Scope.Platform), release)
	if err != nil {
		return false, nil, err
	}
	projection, err := s.pinRouteStageAssignment(ctx, assigned)
	if err != nil {
		return false, nil, err
	}
	var activated bool
	var blocked error
	var wakeKeys []string
	stages := [...]domain.NativeStage{domain.PrepareEgress, domain.PrepareReturn, domain.ProtectIngress, domain.ActivateIngress}
	for _, phase := range stages {
		artifact, step, err := compiler.VerifyAssignedStagedRouteOperation(projection.record.Projection, assigned, phase)
		if err != nil {
			return false, nil, err
		}
		id := step.Local.Identity(work.TenantID)
		wakeKeys = append(wakeKeys, routeStageReadyKey(s.root, id, assigned.Fence), routeStageObservationKey(s.root, id, assigned.Fence))
		ready, err := s.reconcileRouteStage(ctx, assigned, id, canRearmPFProtection(artifact, assigned))
		if err != nil {
			blocked = err
		}
		if phase == domain.ActivateIngress {
			activated = ready
		}
	}
	return activated, wakeKeys, blocked
}

func (s *Store) reconcileRouteStage(ctx context.Context, assignment domain.RouteStageAssignment, target domain.RouteStageIdentity, rearmPF bool) (bool, error) {
	permitKey := routeStagePermitKey(s.root, target)
	readyKey := routeStageReadyKey(s.root, target, assignment.Fence)
	names := []string{permitKey, readyKey}
	if target.Stage == domain.ActivateIngress {
		names = append(names, routeStageConfirmedKey(s.root, target.Scope))
	}
	view, err := s.txn(ctx).Then(routedDependencyReads(names)...).Commit()
	if err != nil {
		return false, err
	}
	rows, err := transactionReads(view.Responses, len(names))
	if err != nil {
		return false, ErrRoutedSchedule
	}
	attempt := uint64(1)
	if rows[0] != nil {
		record, valid := s.readPreviousRouteStage(ctx, assignment, rows[0])
		current := record.Permit
		if !valid || current.AttemptFence == math.MaxUint64 {
			return false, ErrRoutedSchedule
		}
		if current.Assignment == assignment && current.Target == target {
			confirmed, err := s.checkScheduledRouteStage(ctx, current, names, rows)
			if err != nil || confirmed && (!rearmPF || !renewablePFProtection(current)) {
				return confirmed, err
			}
			// Respect a manually issued attempt until its own bound expires.
			expiry, _ := time.Parse(time.RFC3339Nano, current.ExpiresAt)
			if time.Now().Before(expiry) || current.OperationID != scheduledRouteStageID(assignment, target, current.AttemptFence) {
				return confirmed, nil
			}
		} else if !s.newerRouteStage(ctx, assignment, target, current) {
			return false, ErrRoutedSchedule
		}
		attempt = current.AttemptFence + 1
	} else if rows[1] != nil || len(rows) == 3 && !s.stagePredecessorMatches(ctx, assignment, rows[2]) {
		return false, ErrRoutedSchedule
	}
	_, err = s.issueRouteStage(ctx, assignment, target.Stage, scheduledRouteStageID(assignment, target, attempt), scheduledRouteStageTTL, true)
	if errors.Is(err, ErrRoutedDependency) {
		return false, nil
	}
	return false, err
}

func scheduledRouteStageID(assignment domain.RouteStageAssignment, target domain.RouteStageIdentity, attempt uint64) string {
	return "stage-auto-" + digestBytes([]byte(strings.Join([]string{
		assignment.AuthorityID, assignment.Epoch, strconv.FormatUint(assignment.AuthorityGeneration, 10),
		assignment.Scope.TenantID, assignment.Release.WorkID, strconv.FormatUint(assignment.Fence, 10),
		target.StepID, strconv.FormatUint(attempt, 10),
	}, "\x00")))
}

func (s *Store) checkScheduledRouteStage(ctx context.Context, permit domain.RouteStagePermit,
	names []string, rows []*mvccpb.KeyValue,
) (bool, error) {
	scope, operation := permit.Target.Scope, permit.OperationID
	historyKey := routeStageOperationKey(s.root, scope, operation)
	receiptKey := routeStageReceiptKey(s.root, scope, operation)
	check := make([]clientv3.Cmp, 0, len(names))
	for i, key := range names {
		check = append(check, recordCondition(key, rows[i]))
	}
	view, err := s.txn(ctx).If(check...).Then(clientv3.OpGet(historyKey), clientv3.OpGet(receiptKey)).Commit()
	if err != nil || !view.Succeeded {
		return false, ErrRoutedSchedule
	}
	proofs, err := transactionReads(view.Responses, 2)
	if err != nil || !sameDurableAssignment(rows[0], proofs[0]) {
		return false, ErrRoutedSchedule
	}
	ready := rows[1]
	active := len(rows) == 3
	receipt := proofs[1]
	if receipt == nil && ready == nil && (!active || s.stagePredecessorMatches(ctx, permit.Assignment, rows[2])) {
		return false, nil
	}
	signed, valid := readSignedRouteStage(receipt, s.writer.head)
	if !valid || !immutableKV(receipt) || receipt.ModRevision <= proofs[0].ModRevision ||
		!signed.Receipt.Permit.Equal(permit) || !sameDurableAssignment(ready, receipt) ||
		active && !sameDurableAssignment(rows[2], receipt) {
		// Missing or inconsistent ready evidence after a receipt is a
		// recovery decision. Automatic scheduling cannot repeat the stage.
		return false, ErrRoutedSchedule
	}
	return true, nil
}
