package etcd

import (
	"context"
	"slices"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func supportsRearmingPFProtection(artifact compiler.StagedRouteNodeArtifact) bool {
	return artifact.Inputs.CompilerVersion == compiler.MixedRouteReleaseCompilerV3 &&
		artifact.OPNsense != nil && artifact.OPNsense.Native.Policy != nil &&
		(len(artifact.OPNsense.PreparedPaths) > 0 || artifact.OPNsense.Native.Policy.Removal != nil)
}

func canRearmPFProtection(artifact compiler.StagedRouteNodeArtifact, assignment domain.RouteStageAssignment) bool {
	if !supportsRearmingPFProtection(artifact) {
		return false
	}
	policy := artifact.OPNsense.Native.Policy
	// A first routed release can renew its prepared path, but cannot
	// renew a withdrawal without a confirmed predecessor.
	return assignment.PredecessorDigest != "" || policy.WithdrawFrom == nil && policy.Removal == nil
}

// Wait for the downstream preparations before starting a bounded native hold.
func (s *Store) pinProtectionConsumers(ctx context.Context, protect domain.RouteStagePermit, raw []byte, withdrawal bool) ([]domain.RouteStageIdentity, routedDependencyChecks, error) {
	var empty routedDependencyChecks
	release := protect.Assignment.Release
	steps, err := compiler.StagedRouteReleaseSteps(raw, protect.Target.Scope.TenantID, release.PlanHash)
	if err != nil {
		return nil, empty, err
	}
	byID := make(map[string]compiler.StagedRouteStep, len(steps))
	for _, step := range steps {
		byID[step.Step.ID] = step
	}
	var consumers []domain.RouteStageIdentity
	var downstream routedDependencyChecks
	for _, step := range steps {
		if !slices.Contains(step.Step.Prerequisites, protect.Target.StepID) &&
			!(withdrawal && step.Scope.Platform == compiler.RoutePlatformOpenWrt && step.Step.Stage == domain.ActivateIngress) {
			continue
		}
		consumer := step.Identity(protect.Target.Scope.TenantID)
		consumers = append(consumers, consumer)
		if consumer.Stage != domain.ActivateIngress || consumer.Scope == protect.Target.Scope ||
			len(downstream.conditions) > 0 && downstream.fresh() {
			continue
		}
		prerequisites := protectionPreparations(byID, step, protect.Target.StepID)
		if _, checks, err := s.pinRouteStagePrerequisites(ctx, protect.Assignment, prerequisites); err == nil && checks.fresh() {
			downstream = checks
		}
	}
	if len(downstream.conditions) == 0 || !downstream.fresh() {
		return nil, empty, ErrRoutedDependency
	}
	return consumers, downstream, nil
}

// An activation downstream of a transit node may itself be waiting for the
// originating hold. Prepare the complete downstream branch before opening
// that hold, then let the signed activation dependencies order the writes.
func protectionPreparations(byID map[string]compiler.StagedRouteStep, consumer compiler.StagedRouteStep, protectionID string) []compiler.StagedRouteStep {
	seen := map[string]bool{protectionID: true}
	pending := slices.Clone(consumer.Step.Prerequisites)
	var preparations []compiler.StagedRouteStep
	for len(pending) != 0 {
		id := pending[0]
		pending = pending[1:]
		if seen[id] {
			continue
		}
		seen[id] = true
		step := byID[id]
		if step.Step.Stage == domain.ActivateIngress {
			pending = append(pending, step.Step.Prerequisites...)
		} else {
			preparations = append(preparations, step)
		}
	}
	return preparations
}

// A terminal may serve retired device classes that no longer appear in the
// successor path graph. Check their signed ingress hold before cutting over
// terminal rules, including in already-published withdrawal assignments.
func (s *Store) pinWithdrawalProtection(ctx context.Context, raw []byte, assignment domain.RouteStageAssignment,
	target domain.RouteStageIdentity,
) (routedDependencyChecks, error) {
	if target.Platform != string(compiler.RoutePlatformOpenWrt) || target.Stage != domain.ActivateIngress {
		return routedDependencyChecks{}, nil
	}
	guards, err := compiler.StagedWithdrawalProtectionSteps(raw, target.Scope.TenantID, assignment.Release.PlanHash)
	if err != nil {
		return routedDependencyChecks{}, err
	}
	_, checks, err := s.pinRouteStagePrerequisites(ctx, assignment, guards)
	return checks, err
}

// A live consumer can still use the old hold. A completed downstream
// consumer can keep its immutable receipt when the same PF release rearms.
func (s *Store) pinUnconsumedProtection(ctx context.Context, protect domain.RouteStagePermit, raw []byte, now time.Time, withdrawal bool) (routedDependencyChecks, error) {
	var empty routedDependencyChecks
	consumers, downstream, err := s.pinProtectionConsumers(ctx, protect, raw, withdrawal)
	if err != nil {
		return empty, err
	}
	permitKeys := make([]string, 0, len(consumers))
	for _, consumer := range consumers {
		permitKeys = append(permitKeys, routeStagePermitKey(s.root, consumer))
	}
	read, err := s.txn(ctx).Then(routedDependencyReads(permitKeys)...).Commit()
	if err != nil {
		return empty, err
	}
	rows, err := transactionReads(read.Responses, len(permitKeys))
	if err != nil {
		return empty, err
	}
	var pins []clientv3.Cmp
	var unfinished []string
	var attempts []domain.RouteStagePermit
	for i, row := range rows {
		pins = append(pins, recordCondition(permitKeys[i], row))
		if row == nil {
			continue
		}
		record, valid := readRouteStageRecord(row, s.writer.head)
		permit := record.Permit
		expires, _ := time.Parse(time.RFC3339Nano, permit.ExpiresAt)
		if !valid || now.Before(expires) {
			return empty, ErrRoutedDependency
		}
		target, release := consumers[i], protect.Assignment.Release
		if old := permit.Assignment.Release; old != release {
			// A slot may still hold a predecessor activation while this
			// publication has issued none. Its expired permit is bound to
			// the predecessor and cannot consume this publication's hold.
			if old.ResourceID != release.ResourceID || old.Revision >= release.Revision ||
				permit.Target.Scope != target.Scope || permit.Target.Platform != target.Platform ||
				permit.Target.StepID != target.StepID || permit.Target.Stage != target.Stage {
				return empty, ErrRoutedDependency
			}
			continue
		}
		if permit.Target != target {
			return empty, ErrRoutedDependency
		}
		unfinished = append(unfinished, routeStageReadyKey(s.root, permit.Target, permit.Assignment.Fence),
			routeStageReceiptKey(s.root, permit.Target.Scope, permit.OperationID))
		attempts = append(attempts, permit)
	}
	if len(unfinished) == 0 {
		downstream.conditions = append(downstream.conditions, pins...)
		return downstream, nil
	}
	read, err = s.txn(ctx).If(pins...).Then(routedDependencyReads(unfinished)...).Commit()
	if err != nil {
		return empty, err
	}
	if !read.Succeeded {
		return empty, ErrRoutedDependency
	}
	rows, err = transactionReads(read.Responses, len(unfinished))
	if err != nil {
		return empty, err
	}
	for i, permit := range attempts {
		ready, receipt := rows[2*i], rows[2*i+1]
		if ready != nil || receipt != nil {
			if !s.completedProtectionConsumer(protect, permit, ready, receipt, withdrawal) {
				return empty, ErrRoutedDependency
			}
		}
		pins = append(pins, recordCondition(unfinished[2*i], ready), recordCondition(unfinished[2*i+1], receipt))
	}
	downstream.conditions = append(downstream.conditions, pins...)
	return downstream, nil
}

func (s *Store) completedProtectionConsumer(protect, consumer domain.RouteStagePermit, ready, receipt *mvccpb.KeyValue, withdrawal bool) bool {
	proof, valid := readSignedRouteStage(receipt, s.writer.head)
	if consumer.Target.Stage != domain.ActivateIngress || consumer.Target.Scope == protect.Target.Scope ||
		consumer.Assignment.Release != protect.Assignment.Release ||
		!valid || !immutableKV(receipt) || !proof.Receipt.Permit.Equal(consumer) || !sameDurableAssignment(ready, receipt) {
		return false
	}
	if withdrawal {
		return true
	}
	return slices.ContainsFunc(consumer.Prerequisites, func(pin domain.RouteStagePin) bool {
		return pin.Identity == protect.Target && pin.AssignmentFence == protect.Assignment.Fence && pin.AttemptFence <= protect.AttemptFence
	})
}

// A completed downstream stage may still name the earlier ingress hold.
// Verify that the immutable receipt covered the same protection step and
// assignment. The caller still verifies the current hold.
func (s *Store) pinEarlierPFHold(ctx context.Context, current, earlier domain.RouteStagePin, checks *routedDependencyChecks) error {
	target := current.Identity
	if target.Platform != string(compiler.RoutePlatformOPNsense) || target.Stage != domain.ProtectIngress ||
		target != earlier.Identity || current.AssignmentFence != earlier.AssignmentFence || earlier.AttemptFence >= current.AttemptFence {
		return ErrRoutedDependency
	}
	key := routeStageAssignmentKey(s.root, target.Scope)
	result, err := s.txn(ctx).Then(clientv3.OpGet(key)).Commit()
	if err != nil {
		return ErrRoutedDependency
	}
	rows, err := transactionReads(result.Responses, 1)
	if err != nil {
		return ErrRoutedDependency
	}
	assigned, err := s.readStagedRouteAssignment(rows[0], target.Scope)
	a := assigned.Assignment
	if err != nil || a.Fence != current.AssignmentFence {
		return ErrRoutedDependency
	}
	artifact, _, err := compiler.VerifyStagedRouteNodeArtifact(assigned.Projection, target.Scope.TenantID,
		stageProjectionScope(target.Scope, target.Platform), target.Stage, a.Release.PlanHash)
	if err != nil || !canRearmPFProtection(artifact, a) {
		return ErrRoutedDependency
	}
	operation := scheduledRouteStageID(a, target, earlier.AttemptFence)
	permitKey := routeStageOperationKey(s.root, target.Scope, operation)
	receiptKey := routeStageReceiptKey(s.root, target.Scope, operation)
	fence := recordCondition(key, rows[0])
	result, err = s.txn(ctx).If(fence).Then(clientv3.OpGet(permitKey), clientv3.OpGet(receiptKey)).Commit()
	if err != nil || !result.Succeeded {
		return ErrRoutedDependency
	}
	rows, err = transactionReads(result.Responses, 2)
	if err != nil || !immutableKV(rows[0]) || !immutableKV(rows[1]) || rows[1].ModRevision != earlier.ReadyRevision ||
		digestBytes(rows[1].Value) != earlier.ReceiptDigest {
		return ErrRoutedDependency
	}
	record, valid := readRouteStageRecord(rows[0], s.writer.head)
	receipt, signed := readSignedRouteStage(rows[1], s.writer.head)
	p := record.Permit
	if !valid || !signed || !receipt.Receipt.Permit.Equal(p) || p.Assignment != a || p.Target != target ||
		p.AttemptFence != earlier.AttemptFence || p.OperationID != operation || rows[1].ModRevision <= rows[0].ModRevision {
		return ErrRoutedDependency
	}
	checks.conditions = append(checks.conditions, fence, recordCondition(permitKey, rows[0]), recordCondition(receiptKey, rows[1]))
	return nil
}
