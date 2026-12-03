package etcd

import (
	"context"
	"slices"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func supportsRearmingPFProtection(artifact compiler.StagedRouteNodeArtifact) bool {
	return artifact.Inputs.CompilerVersion == compiler.MixedRouteReleaseCompilerV3 &&
		artifact.OPNsense != nil && artifact.OPNsense.Native.Policy != nil && len(artifact.OPNsense.PreparedPaths) > 0
}

// Wait for the downstream preparations before starting a bounded native hold.
func (s *Store) pinProtectionConsumers(ctx context.Context, protect domain.RouteStagePermit, raw []byte) ([]domain.RouteStageIdentity, routedDependencyChecks, error) {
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
		if !slices.Contains(step.Step.Prerequisites, protect.Target.StepID) {
			continue
		}
		consumer := step.Identity(protect.Target.Scope.TenantID)
		consumers = append(consumers, consumer)
		if consumer.Stage != domain.ActivateIngress || consumer.Scope == protect.Target.Scope ||
			len(downstream.conditions) > 0 && downstream.fresh() {
			continue
		}
		var prerequisites []compiler.StagedRouteStep
		for _, id := range step.Step.Prerequisites {
			if id != protect.Target.StepID {
				prerequisites = append(prerequisites, byID[id])
			}
		}
		if _, checks, err := s.pinRouteStagePrerequisites(ctx, protect.Assignment, prerequisites); err == nil && checks.fresh() {
			downstream = checks
		}
	}
	if len(downstream.conditions) == 0 || !downstream.fresh() {
		return nil, empty, ErrRoutedDependency
	}
	return consumers, downstream, nil
}

// Keep the old protection receipt immutable. It may be replaced as the
// active prerequisite only while no dependent step can still use it.
func (s *Store) pinUnconsumedProtection(ctx context.Context, protect domain.RouteStagePermit, raw []byte, now time.Time) (routedDependencyChecks, error) {
	var empty routedDependencyChecks
	consumers, downstream, err := s.pinProtectionConsumers(ctx, protect, raw)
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
	for i, row := range rows {
		if row != nil {
			return empty, ErrRoutedDependency
		}
		pins = append(pins, recordCondition(unfinished[i], nil))
	}
	downstream.conditions = append(downstream.conditions, pins...)
	return downstream, nil
}
