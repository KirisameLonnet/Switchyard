package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/telemetry/pfstage"
)

const routeStageReadinessLifetime = domain.RouteStageReadinessLifetime

func routeStageReceiptKey(root string, scope domain.NodeRecoveryScope, operationID string) string {
	return routeStageScopeKey(root, scope) + "/receipts/" + component(operationID)
}

func routeStageConfirmedKey(root string, scope domain.NodeRecoveryScope) string {
	return routeStageScopeKey(root, scope) + "/activated"
}

func readSignedRouteStage(row *mvccpb.KeyValue, head WriterHead) (domain.SignedRouteStageReceipt, bool) {
	var signed domain.SignedRouteStageReceipt
	if !durableAuthRecord(row, routeStageRecordLimit) || decode(row.Value, &signed) != nil {
		return signed, false
	}
	p := signed.Receipt.Permit
	signer, found := head.routedSigner(p.Target.Scope)
	return signed, found && activeRouteStageAssignment(head, p.Assignment) && signed.Verify(p, signer) == nil
}

func routeStageFreshness(observed string, now time.Time) (time.Time, bool) {
	at, err := time.Parse(time.RFC3339Nano, observed)
	if err != nil {
		return time.Time{}, false
	}
	until := at.Add(routeStageReadinessLifetime)
	return until, !at.After(now.Add(2*time.Second)) && now.Before(until)
}

func (s *Store) pinRouteStagePrerequisites(ctx context.Context, assignment domain.RouteStageAssignment,
	required []compiler.StagedRouteStep,
) ([]domain.RouteStagePin, routedDependencyChecks, error) {
	return s.pinRouteStagePrerequisitesForDecision(ctx, assignment, required, false)
}

func (s *Store) pinRouteStagePrerequisitesForDecision(ctx context.Context, assignment domain.RouteStageAssignment,
	required []compiler.StagedRouteStep, allowExpiredLocal bool,
) ([]domain.RouteStagePin, routedDependencyChecks, error) {
	var pins []domain.RouteStagePin
	var checks routedDependencyChecks
	seen := make(map[string]domain.RouteStagePin)
	for _, step := range required {
		pin, err := s.pinRouteStageDependency(ctx, assignment, step.Identity(assignment.Scope.TenantID), nil, seen, &checks, allowExpiredLocal)
		if err != nil {
			return nil, routedDependencyChecks{}, err
		}
		pins = append(pins, pin)
	}
	return pins, checks, nil
}

// Pin the entire dependency chain. A still-present downstream receipt can
// refer to an earlier upstream attempt whose readiness has been withdrawn.
func (s *Store) pinRouteStageDependency(ctx context.Context, assignment domain.RouteStageAssignment, target domain.RouteStageIdentity,
	want *domain.RouteStagePin, seen map[string]domain.RouteStagePin, checks *routedDependencyChecks, allowExpiredLocal bool,
) (domain.RouteStagePin, error) {
	return s.pinRouteStageDependencyForObservation(ctx, assignment, target, want, seen, checks, allowExpiredLocal, nil)
}

type retainedPeerDependency func(domain.RouteStagePin) (routedDependencyChecks, bool)

func (s *Store) pinRouteStageDependencyForObservation(ctx context.Context, assignment domain.RouteStageAssignment, target domain.RouteStageIdentity,
	want *domain.RouteStagePin, seen map[string]domain.RouteStagePin, checks *routedDependencyChecks, allowExpiredLocal bool,
	retained retainedPeerDependency,
) (domain.RouteStagePin, error) {
	var empty domain.RouteStagePin
	if retained != nil && want != nil && target == want.Identity && len(seen) < 128 &&
		target.Scope.TenantID == assignment.Scope.TenantID && target.Valid() {
		if verified, found := retained(*want); found {
			seen[target.StepID] = *want
			checks.add(verified)
			return *want, nil
		}
	}
	if previous, exists := seen[target.StepID]; exists {
		if previous.Identity != target {
			return empty, ErrRoutedDependency
		}
		if want != nil && *want != previous {
			if err := s.pinEarlierPFHold(ctx, previous, *want, checks); err != nil {
				return empty, err
			}
			return *want, nil
		}
		return previous, nil
	}
	if len(seen) >= 128 || target.Scope.TenantID != assignment.Scope.TenantID || !target.Valid() {
		return empty, ErrRoutedDependency
	}
	// Reserve before descending, so a cycle fails on the sentinel.
	seen[target.StepID] = empty
	unretired := pfScopeNotRetired(s.root, target.Scope)
	assigned, err := s.txn(ctx).If(unretired).Then(clientv3.OpGet(routeStageAssignmentKey(s.root, target.Scope))).Commit()
	if err != nil || !assigned.Succeeded {
		return empty, ErrRoutedDependency
	}
	assignedRows, err := transactionReads(assigned.Responses, 1)
	if err != nil {
		return empty, ErrRoutedDependency
	}
	provider, err := s.readStagedRouteAssignment(assignedRows[0], target.Scope)
	if err != nil || provider.Assignment.Release != assignment.Release || provider.Assignment.Platform != target.Platform {
		return empty, ErrRoutedDependency
	}
	generationFence := provider.Assignment.Fence
	key := routeStageReadyKey(s.root, target, generationFence)
	observationKey := routeStageObservationKey(s.root, target, generationFence)
	inputs := []string{key, observationKey}
	if target.Stage == domain.ActivateIngress {
		inputs = append(inputs, routeStageConflictKey(s.root, target, generationFence))
		if target.SupportsRouteGuard() {
			inputs = append(inputs, routeStageGuardChangeKey(s.root, target, generationFence))
		}
	}
	view, err := s.txn(ctx).Then(routedDependencyReads(inputs)...).Commit()
	if err != nil {
		return empty, ErrRoutedDependency
	}
	rows, err := transactionReads(view.Responses, len(inputs))
	if err != nil || len(inputs) >= 3 && rows[2] != nil {
		return empty, ErrRoutedDependency
	}
	ready := rows[0]
	signed, valid := readSignedRouteStage(ready, s.writer.head)
	p := signed.Receipt.Permit
	if !valid || p.Target != target || p.Assignment != provider.Assignment || p.Assignment.Release != assignment.Release ||
		p.Assignment.Scope == assignment.Scope && p.Assignment != assignment {
		return empty, ErrRoutedDependency
	}
	observation := rows[1]
	if p.RecoveryFrom != "" && observation == nil {
		// A recovered native installation is recorded before its live
		// dependencies have been checked again.
		return empty, ErrRoutedDependency
	}
	observedAt := signed.Receipt.ObservedAt
	var guardChecks routedDependencyChecks
	var guardChange *mvccpb.KeyValue
	if len(inputs) == 4 {
		guardChange = rows[3]
	}
	if len(inputs) == 4 && rows[3] != nil {
		change, history, err := s.pinGuardChangeHistory(ctx, signed, rows[3])
		if err != nil || change.Action != "resume" || observation == nil {
			return empty, ErrRoutedDependency
		}
		latest, err := readRouteStageObservation(observation, ready, signed, s.writer.head)
		if err != nil || latest.Observation.GuardChangeFence != change.Fence || latest.Observation.NativeGuardDigest == "" {
			return empty, ErrRoutedDependency
		}
		guardChecks.conditions = append(guardChecks.conditions, history)
	}
	if observation != nil {
		latest, err := readRouteStageObservation(observation, ready, signed, s.writer.head)
		if err != nil {
			return empty, ErrRoutedDependency
		}
		observedAt = latest.Observation.ObservedAt
	}
	protection := routedDependencyChecks{}
	if target.SupportsRouteGuard() && target.Stage == domain.ProtectIngress {
		observedAt, protection, err = s.routeStageGuardFreshness(ctx, signed, ready, observedAt, provider.Projection)
		if err != nil {
			return empty, ErrRoutedDependency
		}
	}
	now := time.Now()
	horizon, fresh := routeStageFreshness(observedAt, now)
	local := target.Scope == assignment.Scope
	// A scheduled OpenWrt decision can retain an expired, authenticated local
	// preparation to explain refusal. Claims and receipts still require freshness.
	expiredLocalPreparation := allowExpiredLocal && local && target.Stage != domain.ActivateIngress &&
		!horizon.IsZero() && !now.Before(horizon)
	if !fresh && !expiredLocalPreparation {
		return empty, ErrRoutedDependency
	}
	pin := domain.RouteStagePin{Identity: target, AssignmentFence: p.Assignment.Fence, AttemptFence: p.AttemptFence,
		ReceiptDigest: digestBytes(ready.Value), ReadyRevision: ready.ModRevision}
	names := []string{routeStageReceiptKey(s.root, p.Target.Scope, p.OperationID), routeStagePermitKey(s.root, target),
		routeStageOperationKey(s.root, p.Target.Scope, p.OperationID), routeStageAssignmentKey(s.root, p.Target.Scope),
		routeStageAssignmentHistory(s.root, p.Assignment)}
	view, err = s.txn(ctx).If(recordCondition(key, ready)).Then(routedDependencyReads(names)...).Commit()
	if err != nil || !view.Succeeded {
		return empty, ErrRoutedDependency
	}
	rows, err = transactionReads(view.Responses, len(names))
	if err != nil || !sameDurableAssignment(ready, rows[0]) || !durableAuthRecord(rows[0], routeStageRecordLimit) ||
		!sameDurableAssignment(rows[1], rows[2]) || !durableAuthRecord(rows[2], routeStageRecordLimit) ||
		!stagedAssignmentMatchesHistory(rows[3], rows[4]) {
		return empty, ErrRoutedDependency
	}
	active, valid := readRouteStageRecord(rows[1], s.writer.head)
	current, err := s.readStagedRouteAssignment(rows[3], target.Scope)
	if !valid || !active.Permit.Equal(p) || err != nil || current.Assignment != p.Assignment || ready.ModRevision <= rows[1].ModRevision {
		return empty, ErrRoutedDependency
	}
	fence := routedDependencyChecks{expiresAt: horizon, latestStageReportRevision: ready.ModRevision}
	if observation != nil {
		fence.latestStageReportRevision = observation.ModRevision
	}
	if local {
		fence.localExpiresAt = horizon
		if target.Stage == domain.PrepareEgress || target.Stage == domain.PrepareReturn {
			fence.localPreparationReadyAt, _ = time.Parse(time.RFC3339Nano, signed.Receipt.ObservedAt)
			fence.localPreparationReadyRevision = ready.ModRevision
		}
	}
	fence.conditions = append(fence.conditions, unretired, recordCondition(key, ready), recordCondition(observationKey, observation))
	if len(inputs) >= 3 {
		fence.conditions = append(fence.conditions, recordCondition(inputs[2], nil))
	}
	if len(inputs) == 4 {
		fence.conditions = append(fence.conditions, recordCondition(inputs[3], guardChange))
	}
	for i, name := range names {
		fence.conditions = append(fence.conditions, recordCondition(name, rows[i]))
	}
	checks.add(fence)
	checks.add(guardChecks)
	checks.add(protection)
	for i := range p.Prerequisites {
		dependency := &p.Prerequisites[i]
		if _, err := s.pinRouteStageDependencyForObservation(ctx, assignment, dependency.Identity, dependency, seen, checks, allowExpiredLocal, retained); err != nil {
			return empty, err
		}
	}
	seen[target.StepID] = pin
	if want != nil && *want != pin {
		if err := s.pinEarlierPFHold(ctx, pin, *want, checks); err != nil {
			return empty, err
		}
		return *want, nil
	}
	return pin, nil
}

// RecordRouteStageReceipt records an immutable native result and publishes
// readiness together. A historical retry does not resurrect readiness.
func (s *Store) RecordRouteStageReceipt(ctx context.Context, signed domain.SignedRouteStageReceipt) error {
	if s == nil || s.writer == nil || ctx == nil {
		return domain.ErrRouteStageReceipt
	}
	if signed.Receipt.FailureCode != "" {
		return s.recordRouteStageFailure(ctx, signed)
	}
	p := signed.Receipt.Permit
	head := s.writer.head
	signer, found := head.routedSigner(p.Target.Scope)
	if !found || !activeRouteStageAssignment(head, p.Assignment) || signed.Verify(p, signer) != nil {
		return fmt.Errorf("%w: inactive signer, assignment or signature", domain.ErrRouteStageReceipt)
	}
	raw, err := json.Marshal(signed)
	if err != nil || len(raw) > routeStageRecordLimit {
		return domain.ErrRouteStageReceipt
	}
	return s.writeRouteStageReceipt(ctx, signed.Receipt, func() ([]clientv3.Cmp, []clientv3.Op, error) {
		return s.prepareRouteStageReceipt(ctx, signed, raw)
	})
}

func (s *Store) prepareRouteStageReceipt(ctx context.Context, signed domain.SignedRouteStageReceipt, raw []byte) ([]clientv3.Cmp, []clientv3.Op, error) {
	p := signed.Receipt.Permit
	head := s.writer.head
	scope := p.Target.Scope
	names := []string{routeStageOperationKey(s.root, scope, p.OperationID), routeStageReceiptKey(s.root, scope, p.OperationID),
		routeStagePermitKey(s.root, p.Target), routeStageReadyKey(s.root, p.Target, p.Assignment.Fence)}
	if p.Target.Stage == domain.ActivateIngress {
		names = append(names, routeStageConfirmedKey(s.root, scope))
	}
	view, err := s.txn(ctx).If(pfScopeNotRetired(s.root, scope)).Then(routedDependencyReads(names)...).Commit()
	if err != nil {
		return nil, nil, fmt.Errorf("%w: read stage admission state: %v", domain.ErrRouteStageReceipt, err)
	}
	if !view.Succeeded {
		return nil, nil, domain.ErrPFContinuationScopeRetired
	}
	rows, err := transactionReads(view.Responses, len(names))
	if err != nil || !immutableKV(rows[0]) {
		return nil, nil, domain.ErrRouteStageReceipt
	}
	issued, valid := readRouteStageRecord(rows[0], head)
	if !valid || !issued.Permit.Equal(p) {
		return nil, nil, fmt.Errorf("%w: signed permit differs from issued operation", domain.ErrRouteStageReceipt)
	}
	if rows[1] != nil {
		if !durableAuthRecord(rows[1], routeStageRecordLimit) || !immutableKV(rows[1]) ||
			rows[1].ModRevision <= rows[0].ModRevision || !bytes.Equal(rows[1].Value, raw) {
			return nil, nil, domain.ErrRouteStageReceipt
		}
		return nil, nil, nil
	}
	now := time.Now()
	if !sameDurableAssignment(rows[2], rows[0]) || rows[3] != nil {
		return nil, nil, fmt.Errorf("%w: active attempt or readiness changed", domain.ErrRouteStageReceipt)
	}
	if !p.ValidAt(now) {
		return nil, nil, fmt.Errorf("%w: the execution permit is no longer valid", domain.ErrRouteStageReceipt)
	}
	if len(rows) == 5 && !s.stagePredecessorMatches(ctx, p.Assignment, rows[4]) {
		return nil, nil, fmt.Errorf("%w: the installed predecessor changed", domain.ErrRouteStageReceipt)
	}
	base, deps, err := s.pinRouteStageWrite(ctx, issued, now)
	if err != nil {
		return nil, nil, fmt.Errorf("recheck stage execution inputs: %w", err)
	}
	if len(rows) == 5 && rows[4] != nil && rows[4].ModRevision != base.PredecessorRevision {
		return nil, nil, domain.ErrRouteStageReceipt
	}
	conditions := deps.conditions
	for i, name := range names {
		conditions = append(conditions, recordCondition(name, rows[i]))
	}
	now = time.Now()
	if _, fresh := routeStageFreshness(signed.Receipt.ObservedAt, now); !fresh || !deps.fresh() || !p.ValidAt(now) {
		return nil, nil, fmt.Errorf("%w: execution, observation or dependency window is no longer valid", domain.ErrRouteStageReceipt)
	}
	writes := []clientv3.Op{clientv3.OpPut(names[1], string(raw)), clientv3.OpPut(names[3], string(raw))}
	if len(names) == 5 {
		writes = append(writes, clientv3.OpPut(names[4], string(raw)))
	}
	conditions, err = compactGuardComparisons(conditions)
	if err != nil {
		return nil, nil, domain.ErrRouteStageReceipt
	}
	return conditions, writes, nil
}

func (s *Store) writeRouteStageReceipt(ctx context.Context, receipt domain.RouteStageReceipt,
	prepare func() ([]clientv3.Cmp, []clientv3.Op, error),
) (resultErr error) {
	ctx, finish := pfstage.Begin(ctx, receipt.Permit, "controller")
	defer func() { finish(resultErr) }()
	pfstage.Observe(ctx, receipt.ObservedAt)
	for range routeStageCompareAttempts {
		step := pfstage.Step(ctx, pfstage.ReceiptAdmission)
		conditions, writes, err := prepare()
		step()
		if err != nil || len(writes) == 0 {
			return err
		}
		start := time.Now()
		step = pfstage.Step(ctx, pfstage.ReceiptCAS)
		written, err := s.txn(ctx).If(conditions...).Then(writes...).Commit()
		step()
		if err != nil {
			return fmt.Errorf("%w: write receipt and readiness: %v", domain.ErrRouteStageReceipt, err)
		}
		if written.Succeeded {
			slog.DebugContext(ctx, "route stage receipt committed", "work", receipt.Permit.Assignment.Release.WorkID,
				"platform", receipt.Permit.Assignment.Platform, "stage", receipt.Permit.Target.Stage,
				"observed_at", receipt.ObservedAt, "revision", written.Header.Revision,
				"cas_started_at", start.UTC(), "cas_finished_at", time.Now().UTC())
			return nil
		}
		// A concurrent observation can renew the same prerequisite between
		// the read and commit. Recheck the original permit and every fence.
	}
	return fmt.Errorf("%w: stage state changed during each admission transaction", domain.ErrRouteStageReceipt)
}
