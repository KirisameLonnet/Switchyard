package etcd

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

type routeStageRecord struct {
	Permit          domain.RouteStagePermit         `json:"permit"`
	ReleaseRevision int64                           `json:"releaseModRevision"`
	InputFence      string                          `json:"inputFence"`
	RequestedTTL    time.Duration                   `json:"requestedTtlNanos"`
	Recovery        *domain.SignedRouteStageReceipt `json:"recovery,omitempty"`
}

const minimumScheduledNativeActivation = 18 * time.Second
const maximumScheduledNativeActivation = 24 * time.Second

func routeStagePermitKey(root string, target domain.RouteStageIdentity) string {
	return routeStageScopeKey(root, target.Scope) + "/current/" + component(target.StepID)
}

func routeStageOperationKey(root string, scope domain.NodeRecoveryScope, operationID string) string {
	return routeStageScopeKey(root, scope) + "/operations/" + component(operationID)
}

func readRouteStageRecord(row *mvccpb.KeyValue, head WriterHead) (routeStageRecord, bool) {
	var record routeStageRecord
	ok := durableAuthRecord(row, routeStageRecordLimit) && decode(row.Value, &record) == nil &&
		record.Permit.Valid() && activeRouteStageAssignment(head, record.Permit.Assignment) &&
		record.ReleaseRevision > 0 && record.InputFence != "" &&
		(record.Permit.RecoveryFrom == "") == (record.Recovery == nil) &&
		record.RequestedTTL > 0 && record.RequestedTTL <= domain.RouteStagePermitLifetime
	return record, ok
}

// IssueRouteStage prepares or renews one exact step without replacing the
// permits for other steps of this assignment.
func (s *Store) IssueRouteStage(ctx context.Context, assignment domain.RouteStageAssignment, stage domain.NativeStage,
	operationID string, lifetime time.Duration,
) (domain.RouteStagePermit, error) {
	return s.issueRouteStage(ctx, assignment, stage, operationID, lifetime, false)
}

func (s *Store) issueRouteStage(ctx context.Context, assignment domain.RouteStageAssignment, stage domain.NativeStage,
	operationID string, lifetime time.Duration, scheduled bool,
) (issued domain.RouteStagePermit, resultErr error) {
	var empty domain.RouteStagePermit
	started := time.Now()
	branch := "input-validation"
	defer func() {
		if resultErr != nil {
			logRouteStagePermitRejection(ctx, "route stage permit issue rejected", branch, assignment.Scope, stage,
				operationID, assignment.Release.WorkID, resultErr, time.Since(started))
		}
	}()
	if s == nil || s.writer == nil || ctx == nil || !activeRouteStageAssignment(s.writer.head, assignment) ||
		!sandboxNodeID(operationID) || lifetime <= 0 || lifetime > domain.RouteStagePermitLifetime {
		return empty, domain.ErrRouteStagePermit
	}
	release, scope := assignment.Release, assignment.Scope
	branch = "pin-release"
	publication, err := s.pinRoutedRelease(ctx, stagedReleaseKeys(s.root, scope.TenantID, release), release.Revision, release.InputGeneration,
		scope.TenantID, release.ResourceID, release.WorkID, release.PlanHash, release.ArtifactDigest)
	if err != nil {
		return empty, err
	}
	branch = "pin-assignment"
	base, err := s.pinRouteStageAssignment(ctx, assignment)
	if err != nil {
		return empty, err
	}
	branch = "verify-operation"
	artifact, operation, err := compiler.VerifyAssignedStagedRouteOperation(base.record.Projection, assignment, stage)
	if err != nil {
		return empty, domain.ErrRouteStagePermit
	}
	pfWithdrawal := artifact.OPNsense != nil && artifact.OPNsense.Native.Policy != nil &&
		(artifact.OPNsense.Native.Policy.WithdrawFrom != nil || artifact.OPNsense.Native.Policy.Removal != nil)
	target := operation.Local.Identity(scope.TenantID)
	localWindow := scheduled && stage == domain.ActivateIngress && assignment.Platform == string(compiler.RoutePlatformOpenWrt)
	branch = "pin-prerequisites"
	pins, deps, err := s.pinRouteStagePrerequisitesForDecision(ctx, assignment, operation.Prerequisites, localWindow)
	if err != nil {
		return empty, err
	}
	branch = "pin-withdrawal-protection"
	withdrawal, err := s.pinWithdrawalProtection(ctx, publication.raw, assignment, target)
	if err != nil {
		return empty, err
	}
	deps.add(withdrawal)
	scopedPF := assignment.PFContinuation != (domain.PFRouteContinuation{})
	scopedPFProtection := scopedPF && stage == domain.ProtectIngress
	if scopedPF && !scopedPFProtection {
		branch = "pin-pf-continuation"
		continued, err := s.pinPFContinuationExecution(ctx, assignment)
		if err != nil {
			return empty, err
		}
		deps.add(continued)
	}
	permit := domain.RouteStagePermit{SchemaVersion: domain.RouteStagePermitVersion, Assignment: assignment, Target: target,
		OperationID: operationID, AttemptFence: 1, Prerequisites: pins}
	currentKey, historyKey := routeStagePermitKey(s.root, target), routeStageOperationKey(s.root, scope, operationID)
	readyKey := routeStageReadyKey(s.root, target, assignment.Fence)
	observationKey := routeStageObservationKey(s.root, target, assignment.Fence)
	waitKey := routeStageWaitingKey(s.root, target, assignment.Fence)
	names := []string{currentKey, historyKey, readyKey, observationKey, waitKey}
	branch = "read-stage-state"
	view, err := s.txn(ctx).Then(routedDependencyReads(names)...).Commit()
	if err != nil {
		return empty, domain.ErrRouteStagePermit
	}
	rows, err := transactionReads(view.Responses, len(names))
	if err != nil {
		return empty, domain.ErrRouteStagePermit
	}
	now := time.Now()
	conditions := append(base.conditions, publication.conditions...)
	conditions = append(conditions, deps.conditions...)
	var protectionReadiness routedDependencyChecks
	for i, key := range names {
		conditions = append(conditions, recordCondition(key, rows[i]))
	}
	if rows[1] != nil {
		branch = "replay-validation"
		if scopedPFProtection {
			continued, err := s.pinPFContinuationExecution(ctx, assignment)
			if err != nil {
				return empty, err
			}
			deps.add(continued)
			conditions = append(conditions, continued.conditions...)
		}
		known, ok := readRouteStageRecord(rows[1], s.writer.head)
		if !ok || !sameDurableAssignment(rows[0], rows[1]) || !known.Permit.ValidAt(now) {
			return empty, domain.ErrRouteStagePermit
		}
		permit.IssuedAt, permit.ExpiresAt, permit.AttemptFence = known.Permit.IssuedAt, known.Permit.ExpiresAt, known.Permit.AttemptFence
		if !permit.Equal(known.Permit) || known.ReleaseRevision != publication.releaseRevision || known.InputFence != publication.inputFence ||
			known.RequestedTTL != lifetime ||
			!deps.fresh() {
			return empty, domain.ErrRouteStagePermit
		}
		conditions, err = compactGuardComparisons(conditions)
		if err != nil {
			return empty, err
		}
		checked, err := s.txn(ctx).If(conditions...).Then(clientv3.OpGet(currentKey)).Commit()
		if err != nil || !checked.Succeeded {
			return empty, domain.ErrRouteStagePermit
		}
		return known.Permit, nil
	}
	if rows[0] != nil {
		branch = "previous-stage-validation"
		old, ok := s.readPreviousRouteStage(ctx, assignment, rows[0])
		expiry, _ := time.Parse(time.RFC3339Nano, old.Permit.ExpiresAt)
		replacing := s.newerRouteStage(ctx, assignment, target, old.Permit)
		if !ok || old.Permit.AttemptFence == math.MaxUint64 ||
			!replacing && (old.Permit.Assignment != assignment || old.Permit.Target != target || now.Before(expiry)) {
			return empty, domain.ErrRouteStagePermit
		}
		rearm := rows[2] != nil
		if rearm && (replacing || !renewablePFProtection(old.Permit) || !canRearmPFProtection(artifact, assignment) ||
			operationID != scheduledRouteStageID(assignment, target, old.Permit.AttemptFence+1)) {
			return empty, domain.ErrRouteStagePermit
		}
		oldHistory := routeStageOperationKey(s.root, scope, old.Permit.OperationID)
		oldReceipt := routeStageReceiptKey(s.root, scope, old.Permit.OperationID)
		checked, err := s.txn(ctx).Then(clientv3.OpGet(oldHistory), clientv3.OpGet(oldReceipt)).Commit()
		if err != nil {
			return empty, domain.ErrRouteStagePermit
		}
		proof, err := transactionReads(checked.Responses, 2)
		if err != nil || !sameDurableAssignment(rows[0], proof[0]) || !immutableKV(proof[0]) ||
			!replacing && !rearm && proof[1] != nil || rearm && !sameDurableAssignment(rows[2], proof[1]) {
			return empty, domain.ErrRouteStagePermit
		}
		if proof[1] != nil {
			historyHead := s.writer.head
			if old.Permit.Assignment.Epoch != historyHead.Epoch {
				takeover, err := s.stageAssignmentTakeover(ctx, assignment)
				if err != nil || takeover == nil {
					return empty, domain.ErrRouteStagePermit
				}
				historyHead = stageHistoricalHead(historyHead, *takeover)
			}
			signed, valid := readSignedRouteStage(proof[1], historyHead)
			if !valid || !signed.Receipt.Permit.Equal(old.Permit) || !immutableKV(proof[1]) || proof[1].ModRevision <= proof[0].ModRevision {
				return empty, domain.ErrRouteStagePermit
			}
			if rearm {
				observedAt := signed.Receipt.ObservedAt
				if rows[3] != nil {
					sample, err := readRouteStageObservation(rows[3], rows[2], signed, historyHead)
					if err != nil {
						return empty, err
					}
					observedAt = sample.Observation.ObservedAt
				}
				if _, fresh := routeStageFreshness(observedAt, now); fresh {
					return empty, ErrRoutedDependency
				}
				var eligibility routedDependencyChecks
				var err error
				if scopedPF {
					eligibility, err = s.pinPFContinuationProtectionConsumer(ctx, old.Permit, base.record.Projection, now)
				} else {
					eligibility, err = s.pinUnconsumedProtection(ctx, old.Permit, publication.raw, now, pfWithdrawal)
				}
				if err != nil {
					return empty, err
				}
				protectionReadiness = eligibility
				conditions = append(conditions, eligibility.conditions...)
			}
		}
		conditions = append(conditions, recordCondition(oldHistory, proof[0]), recordCondition(oldReceipt, proof[1]))
		if scopedPF && stage == domain.ActivateIngress && !replacing {
			claim, err := s.pinPFActivationClaim(ctx, old.Permit)
			if err != nil {
				return empty, err
			}
			conditions = append(conditions, claim.condition)
			if claim.recorded {
				failureGuard, err := s.pinPFActivationFailure(ctx, old.Permit)
				if err != nil {
					return empty, err
				}
				conditions = append(conditions, failureGuard)
			}
		}
		permit.AttemptFence = old.Permit.AttemptFence + 1
	} else if rows[2] != nil {
		return empty, domain.ErrRouteStagePermit
	}
	if rows[2] == nil && (scopedPFProtection || renewablePFProtection(permit) && supportsRearmingPFProtection(artifact)) {
		if scopedPF {
			protectionReadiness, err = s.pinPFContinuationProtectionConsumer(ctx, permit, base.record.Projection, now)
		} else {
			_, protectionReadiness, err = s.pinProtectionConsumers(ctx, permit, publication.raw, pfWithdrawal)
		}
		if err != nil {
			return empty, err
		}
		conditions = append(conditions, protectionReadiness.conditions...)
	}
	fixedPFProtectionWindow := false
	if scopedPFProtection {
		continued, err := s.pinPFContinuationExecution(ctx, assignment)
		if err != nil && (!continued.requiresOpenWrtPeerRefresh || !errors.Is(err, domain.ErrPFRetainedPeerNotReady)) {
			return empty, err
		}
		deps.add(continued)
		if continued.requiresOpenWrtPeerRefresh {
			now = time.Now()
			continued.expiresAt = deps.expiresAt
			window, windowErr := pfContinuationProtectionWindow(now, lifetime, protectionReadiness, continued,
				pfWithdrawal)
			if windowErr != nil {
				return empty, windowErr
			}
			if err != nil {
				return empty, err
			}
			lifetime = window
			fixedPFProtectionWindow = true
		}
		conditions = append(conditions, continued.conditions...)
	}
	requestedTTL := lifetime
	scheduledActivation := stage == domain.ActivateIngress &&
		operationID == scheduledRouteStageID(assignment, target, permit.AttemptFence)
	pfActivation := scheduledActivation && supportsRearmingPFProtection(artifact)
	openWrtActivation := scheduledActivation && assignment.Platform == string(compiler.RoutePlatformOpenWrt)
	boundedActivation := scheduledActivation && (pfActivation || openWrtActivation || !deps.protectionEnds.IsZero())
	if boundedActivation {
		now = time.Now()
	}
	if !fixedPFProtectionWindow {
		lifetime = routeStageExecutionWindow(now, lifetime, deps, boundedActivation)
	}
	minimumActivation := minimumScheduledNativeActivation
	if scheduledActivation && (len(withdrawal.conditions) != 0 || pfWithdrawal) {
		// Allow time for the terminal's native reload and authenticated
		// readback, within the signed ingress hold's rollback boundary.
		lifetime = min(requestedTTL, 36*time.Second, deps.protectionEnds.Sub(now))
		minimumActivation = 27 * time.Second
	}
	localBound := openWrtActivation && !deps.localExpiresAt.IsZero() && deps.localExpiresAt.Sub(now) <= lifetime
	if openWrtActivation {
		lifetime = openWrtActivationWindow(now, lifetime, deps.localExpiresAt)
	}
	// Both native firewall reloads need time to pick up the permit, write
	// the rules, and report signed readback.
	activationFloor := pfActivation || openWrtActivation
	end := now.Add(lifetime)
	if code := routeStageWindowCode(end, now, minimumActivation, localBound); activationFloor && code != "" {
		branch = "activation-window-insufficient"
		s.recordRouteStageWindow(ctx, permit, waitKey, code, end, now, minimumActivation, rows[4], conditions)
		return empty, ErrRoutedDependency
	}
	permit.IssuedAt, permit.ExpiresAt = now.UTC().Format(time.RFC3339Nano), end.UTC().Format(time.RFC3339Nano)
	if !protectionReadiness.fresh() {
		branch = "protection-readiness-expired"
		return empty, ErrRoutedDependency
	}
	branch = "verify-permit"
	if _, _, err := compiler.VerifyAssignedStagedRoutePermit(base.record.Projection, permit, time.Now()); err != nil || !deps.fresh() {
		return empty, domain.ErrRouteStagePermit
	}
	record := routeStageRecord{Permit: permit, ReleaseRevision: publication.releaseRevision, InputFence: publication.inputFence, RequestedTTL: requestedTTL}
	raw, err := json.Marshal(record)
	if err != nil || len(raw) > routeStageRecordLimit {
		return empty, domain.ErrRouteStagePermit
	}
	branch = "compare-guards"
	conditions, err = compactGuardComparisons(conditions)
	if err != nil {
		return empty, err
	}
	writes := []clientv3.Op{clientv3.OpPut(currentKey, string(raw)), clientv3.OpPut(historyKey, string(raw)),
		clientv3.OpDelete(readyKey), clientv3.OpDelete(observationKey)}
	if activationFloor {
		writes = append(writes, clientv3.OpDelete(waitKey))
	}
	beforeWrite := time.Now()
	if code := routeStageWindowCode(end, beforeWrite, minimumActivation, localBound); activationFloor && code != "" {
		branch = "activation-window-insufficient"
		s.recordRouteStageWindow(ctx, permit, waitKey, code, end, beforeWrite, minimumActivation, rows[4], conditions)
		return empty, ErrRoutedDependency
	}
	branch = "issue-transaction"
	written, err := s.txn(ctx).If(conditions...).Then(writes...).Commit()
	if err != nil || !written.Succeeded {
		return empty, domain.ErrRouteStagePermit
	}
	if activationFloor {
		slog.DebugContext(ctx, "scheduled route activation permit committed", "work", release.WorkID, "platform", assignment.Platform,
			"prerequisite_revision", deps.latestStageReportRevision,
			"issue_entered_at", started.UTC(), "issued_at", now.UTC(), "expires_at", end.UTC(),
			"cas_started_at", beforeWrite.UTC(), "cas_finished_at", time.Now().UTC(), "revision", written.Header.Revision)
	}
	return permit, nil
}

func routeStageWaitingKey(root string, target domain.RouteStageIdentity, fence uint64) string {
	return routeStageGenerationKey(root, target.Scope, fence) + "/waiting/" + component(target.StepID)
}

func routeStageWindowCode(end, now time.Time, minimum time.Duration, localBound bool) string {
	if end.Sub(now) >= minimum {
		return ""
	}
	if localBound {
		return domain.RouteStageLocalWindowInsufficient
	}
	return domain.RouteStageProtectionWindowInsufficient
}

func (s *Store) recordRouteStageWindow(ctx context.Context, permit domain.RouteStagePermit, key, code string,
	end, checkedAt time.Time, minimum time.Duration, previous *mvccpb.KeyValue, guards []clientv3.Cmp,
) {
	// A duplicate decision leaves the waiting record and its revision intact.
	if previous != nil && string(previous.Value) == code {
		return
	}
	guards, err := compactGuardComparisons(guards)
	if err != nil {
		return
	}
	recorded, err := s.txn(ctx).If(guards...).Then(clientv3.OpPut(key, code)).Commit()
	if err == nil && recorded.Succeeded {
		slog.DebugContext(ctx, "scheduled route activation permit deferred", "work", permit.Assignment.Release.WorkID,
			"platform", permit.Assignment.Platform, "code", code, "checked_at", checkedAt.UTC(),
			"remaining_ms", end.Sub(checkedAt).Milliseconds(), "minimum_ms", minimum.Milliseconds(), "revision", recorded.Header.Revision)
	}
}

func routeStageExecutionWindow(now time.Time, lifetime time.Duration, dependencies routedDependencyChecks, boundedActivation bool) time.Duration {
	horizon := dependencies.expiresAt
	if boundedActivation {
		// Each claim and the final receipt recheck current signed samples.
		// Renewing a sample does not extend the native rollback deadline.
		horizon = dependencies.protectionEnds
		lifetime = min(lifetime, maximumScheduledNativeActivation)
	}
	if !horizon.IsZero() {
		lifetime = min(lifetime, horizon.Sub(now))
	}
	return lifetime
}

func openWrtActivationWindow(now time.Time, lifetime time.Duration, localExpiresAt time.Time) time.Duration {
	// The same OpenWrt worker refreshes its local preparations and activates
	// the firewall. Those observations cannot renew while it is activating.
	if !localExpiresAt.IsZero() {
		return min(lifetime, localExpiresAt.Sub(now))
	}
	return lifetime
}

func renewablePFProtection(permit domain.RouteStagePermit) bool {
	return permit.Target.Stage == domain.ProtectIngress && permit.Target.Platform == string(compiler.RoutePlatformOPNsense) &&
		permit.Assignment.TakeoverDigest == "" && (permit.Assignment.PredecessorDigest != "" ||
		permit.Assignment.Fence == 1 && permit.Assignment.ExpectedRevision == 0) &&
		domain.EnrolledPolicyTargetResourceID(permit.Target.Scope) != "" &&
		permit.OperationID == scheduledRouteStageID(permit.Assignment, permit.Target, permit.AttemptFence)
}

type pinnedRouteStageAssignment struct {
	record     stagedRouteAssignment
	conditions []clientv3.Cmp
}

// Native observations can refresh between the reads and the final comparison.
// Each retry must pin the same permit and the entire current readiness chain.
const routeStageCompareAttempts = 3

func (s *Store) ClaimRouteStage(ctx context.Context, permit domain.RouteStagePermit) ([]byte, error) {
	if s == nil || s.writer == nil || ctx == nil || !activeRouteStageAssignment(s.writer.head, permit.Assignment) || !permit.ValidAt(time.Now()) {
		logRouteStagePermitRejection(ctx, "route stage authority claim not granted", "permit-precheck",
			permit.Target.Scope, permit.Target.Stage, permit.OperationID, permit.Assignment.Release.WorkID, domain.ErrRouteStagePermit, 0)
		return nil, domain.ErrRouteStagePermit
	}
	for range routeStageCompareAttempts {
		projection, err := s.claimRouteStage(ctx, permit)
		if projection != nil || err != nil {
			return projection, err
		}
	}
	return nil, domain.ErrRouteStagePermit
}

func (s *Store) claimRouteStage(ctx context.Context, permit domain.RouteStagePermit) (projection []byte, resultErr error) {
	start := time.Now()
	branch := "permit-lifetime"
	defer func() {
		if projection == nil {
			logRouteStagePermitRejection(ctx, "route stage authority claim not granted", branch,
				permit.Target.Scope, permit.Target.Stage, permit.OperationID, permit.Assignment.Release.WorkID, resultErr, time.Since(start))
		}
	}()
	if !permit.ValidAt(time.Now()) {
		return nil, domain.ErrRouteStagePermit
	}
	current := routeStagePermitKey(s.root, permit.Target)
	history := routeStageOperationKey(s.root, permit.Target.Scope, permit.OperationID)
	names := []string{current, history}
	conflictIndex := -1
	if permit.Target.Stage == domain.ActivateIngress {
		conflictIndex = len(names)
		names = append(names, routeStageConflictKey(s.root, permit.Target, permit.Assignment.Fence))
	}
	watermarkIndex := len(names)
	names = append(names, routeStageConfirmedKey(s.root, permit.Target.Scope))
	branch = "read-active-permit"
	view, err := s.txn(ctx).Then(routedDependencyReads(names)...).Commit()
	if err != nil {
		return nil, domain.ErrRouteStagePermit
	}
	branch = "permit-and-watermark"
	rows, err := transactionReads(view.Responses, len(names))
	if err != nil || !sameDurableAssignment(rows[0], rows[1]) || conflictIndex >= 0 && rows[conflictIndex] != nil ||
		!s.stageActivationBaseMatches(ctx, permit, rows[watermarkIndex]) {
		return nil, domain.ErrRouteStagePermit
	}
	issued, ok := readRouteStageRecord(rows[1], s.writer.head)
	if !ok || !issued.Permit.Equal(permit) {
		return nil, domain.ErrRouteStagePermit
	}
	branch = "publication-and-readiness"
	base, checks, err := s.pinRouteStageWrite(ctx, issued, time.Now())
	if err != nil {
		return nil, err
	}
	branch = "predecessor-fence"
	if permit.Assignment.PredecessorDigest != "" && s.stagePredecessorMatches(ctx, permit.Assignment, rows[watermarkIndex]) &&
		rows[watermarkIndex].ModRevision != base.PredecessorRevision {
		return nil, domain.ErrRouteStagePermit
	}
	conditions := checks.conditions
	for i, name := range names {
		conditions = append(conditions, recordCondition(name, rows[i]))
	}
	branch = "readiness-lifetime"
	if !checks.fresh() || !permit.ValidAt(time.Now()) {
		return nil, domain.ErrRouteStagePermit
	}
	reads := []clientv3.Op{clientv3.OpGet(current)}
	if permit.Target.Stage == domain.ActivateIngress && permit.Assignment.PFContinuation != (domain.PFRouteContinuation{}) {
		claim, err := s.pinPFActivationClaim(ctx, permit)
		if err != nil {
			return nil, err
		}
		conditions = append(conditions, claim.condition)
		if !claim.recorded {
			reads = append(reads, claim.write)
		}
	}
	branch = "compare-guards"
	conditions, err = compactGuardComparisons(conditions)
	if err != nil {
		return nil, err
	}
	branch = "authorization-transaction"
	checked, err := s.txn(ctx).If(conditions...).Then(reads...).Commit()
	if err != nil || !checks.fresh() || !permit.ValidAt(time.Now()) {
		return nil, domain.ErrRouteStagePermit
	}
	if !checked.Succeeded {
		branch = "authorization-snapshot-changed"
		return nil, nil
	}
	return base.Projection, nil
}

func (s *Store) pinRouteStageExecution(ctx context.Context, issued routeStageRecord, verifiedAt time.Time) (stagedRouteAssignment, routedDependencyChecks, error) {
	base, operation, checks, err := s.pinRouteStageContext(ctx, issued, verifiedAt, true)
	if err != nil {
		return stagedRouteAssignment{}, routedDependencyChecks{}, err
	}
	p := issued.Permit
	pins, dependencies, err := s.pinRouteStagePrerequisites(ctx, p.Assignment, operation.Prerequisites)
	if err != nil {
		return stagedRouteAssignment{}, routedDependencyChecks{}, err
	}
	for i, pin := range pins {
		if pin != p.Prerequisites[i] {
			if err := s.pinEarlierPFHold(ctx, pin, p.Prerequisites[i], &dependencies); err != nil {
				return stagedRouteAssignment{}, routedDependencyChecks{}, err
			}
		}
	}
	checks.add(dependencies)
	return base, checks, nil
}

// pinRouteStageContext verifies an operation's own publication and assignment.
// Execution also needs its transitive readiness. Measuring a local guard does not.
func (s *Store) pinRouteStageContext(ctx context.Context, issued routeStageRecord, verifiedAt time.Time, requireWithdrawalProtection bool) (stagedRouteAssignment, compiler.StagedRouteOperation, routedDependencyChecks, error) {
	var empty stagedRouteAssignment
	var step compiler.StagedRouteOperation
	var checks routedDependencyChecks
	p := issued.Permit
	assignment := p.Assignment
	release, scope := assignment.Release, p.Target.Scope
	base, err := s.pinRouteStageAssignment(ctx, assignment)
	if err != nil {
		return empty, step, checks, err
	}
	publication, err := s.pinRoutedRelease(ctx, stagedReleaseKeys(s.root, scope.TenantID, release), release.Revision, release.InputGeneration,
		scope.TenantID, release.ResourceID, release.WorkID, release.PlanHash, release.ArtifactDigest)
	if err != nil || issued.ReleaseRevision != publication.releaseRevision || issued.InputFence != publication.inputFence {
		return empty, step, checks, domain.ErrRouteStagePermit
	}
	_, operation, err := compiler.VerifyAssignedStagedRoutePermit(base.record.Projection, p, verifiedAt)
	if err != nil {
		return empty, step, checks, err
	}
	checks.conditions = append(checks.conditions, base.conditions...)
	checks.conditions = append(checks.conditions, publication.conditions...)
	if requireWithdrawalProtection && assignment.PFContinuation != (domain.PFRouteContinuation{}) {
		retained, err := s.pinPFContinuationExecution(ctx, assignment)
		if err != nil {
			return empty, step, checks, err
		}
		checks.add(retained)
	}
	if requireWithdrawalProtection {
		withdrawal, err := s.pinWithdrawalProtection(ctx, publication.raw, assignment, p.Target)
		if err != nil {
			return empty, step, checks, err
		}
		checks.add(withdrawal)
	}
	return base.record, operation, checks, nil
}

func (s *Store) pinRouteStageAssignment(ctx context.Context, assignment domain.RouteStageAssignment) (pinnedRouteStageAssignment, error) {
	var empty pinnedRouteStageAssignment
	current := routeStageAssignmentKey(s.root, assignment.Scope)
	history := routeStageAssignmentHistory(s.root, assignment)
	active := pfScopeNotRetired(s.root, assignment.Scope)
	view, err := s.txn(ctx).If(active).Then(clientv3.OpGet(current), clientv3.OpGet(history)).Commit()
	if err != nil {
		return empty, ErrRouteStageAssignment
	}
	if !view.Succeeded {
		return empty, domain.ErrPFContinuationScopeRetired
	}
	rows, err := transactionReads(view.Responses, 2)
	if err != nil || !stagedAssignmentMatchesHistory(rows[0], rows[1]) {
		return empty, ErrRouteStageAssignment
	}
	record, err := s.readStagedRouteAssignment(rows[0], assignment.Scope)
	if err != nil || record.Assignment != assignment {
		return empty, ErrRouteStageAssignment
	}
	checks := []clientv3.Cmp{
		active, recordCondition(current, rows[0]), recordCondition(history, rows[1]),
	}
	if assignment.Platform == "openwrt" {
		guards, err := s.pinPFRetirementPeerInstall(ctx, assignment.Scope, assignment.Release, nil)
		if err != nil {
			return empty, err
		}
		checks = append(checks, guards...)
	}
	if record.PredecessorOperation != "" {
		_, previous, err := s.pinStagePredecessorHistory(ctx, assignment, record.PredecessorOperation, record.Takeover)
		if err != nil {
			return empty, err
		}
		checks = append(checks, previous...)
	}
	return pinnedRouteStageAssignment{record: record, conditions: checks}, nil
}
