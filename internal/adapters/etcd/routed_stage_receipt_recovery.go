package etcd

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strconv"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

const routeStageReceiptRecoveryTTL = 35 * time.Second

// PrepareRouteStageReceiptRecovery issues a read-only successor to an expired
// PF activation. The original proof establishes that the native write already
// took place while authorized. A new proof must measure what is active now.
// When that proof is the restored PF predecessor, report the expired claim
// that stopped its successor so the node can attest the interruption.
func (s *Store) PrepareRouteStageReceiptRecovery(ctx context.Context, proof domain.SignedRouteStageReceipt) (domain.RouteStagePermit, error) {
	permit, err := s.prepareRouteStageReceiptRecovery(ctx, proof)
	if !errors.Is(err, domain.ErrRouteStagePermit) || s == nil || s.writer == nil || ctx == nil {
		return permit, err
	}
	prior := proof.Receipt.Permit
	signer, found := s.writer.head.routedSigner(prior.Target.Scope)
	if prior.Target.Platform != "opnsense" || prior.Target.Stage != domain.ActivateIngress ||
		!found || proof.Verify(prior, signer) != nil {
		return permit, err
	}
	recovery, recoveryErr := s.pinPFContinuationRollbackState(ctx, prior.Target.Scope, true)
	if recoveryErr != nil {
		if errors.Is(recoveryErr, domain.ErrPFContinuationInactive) {
			return permit, err
		}
		return permit, recoveryErr
	}
	supplied, digestErr := proof.Digest()
	expected, expectedErr := recovery.observation.proof.Digest()
	if digestErr != nil || expectedErr != nil || supplied != expected {
		return permit, err
	}
	// Report the original expired permit. It conveys the identity of a
	// failure only and is never a successor permit or permission to execute.
	return recovery.interrupted, nil
}

func (s *Store) prepareRouteStageReceiptRecovery(ctx context.Context, proof domain.SignedRouteStageReceipt) (domain.RouteStagePermit, error) {
	var empty domain.RouteStagePermit
	old := proof.Receipt.Permit
	if s == nil || s.writer == nil || ctx == nil || old.Target.Platform != string(compiler.RoutePlatformOPNsense) ||
		old.Target.Stage != domain.ActivateIngress || old.Assignment.TakeoverDigest != "" || !old.Valid() {
		return empty, domain.ErrRouteStagePermit
	}
	scope := old.Target.Scope
	currentKey := routeStagePermitKey(s.root, old.Target)
	readyKey := routeStageReadyKey(s.root, old.Target, old.Assignment.Fence)
	watermarkKey := routeStageConfirmedKey(s.root, scope)
	keys := []string{currentKey, readyKey, watermarkKey}
	view, err := s.txn(ctx).Then(routedDependencyReads(keys)...).Commit()
	if err != nil {
		return empty, err
	}
	rows, err := transactionReads(view.Responses, len(keys))
	if err != nil || rows[1] != nil || !s.stagePredecessorMatches(ctx, old.Assignment, rows[2]) {
		return empty, domain.ErrRouteStagePermit
	}
	current, valid := readRouteStageRecord(rows[0], s.writer.head)
	active := current.Permit
	if !valid || active.Assignment != old.Assignment || active.Target != old.Target || active.AttemptFence < old.AttemptFence ||
		active.AttemptFence == math.MaxUint64 || active.AttemptFence == old.AttemptFence && !active.Equal(old) {
		return empty, domain.ErrRouteStagePermit
	}
	currentHistory := routeStageOperationKey(s.root, scope, active.OperationID)
	currentReceipt := routeStageReceiptKey(s.root, scope, active.OperationID)
	view, err = s.txn(ctx).Then(clientv3.OpGet(currentHistory), clientv3.OpGet(currentReceipt)).Commit()
	if err != nil {
		return empty, err
	}
	history, err := transactionReads(view.Responses, 2)
	if err != nil || !sameDurableAssignment(rows[0], history[0]) || history[1] != nil {
		return empty, domain.ErrRouteStagePermit
	}
	digest, err := proof.Digest()
	if err != nil {
		return empty, err
	}
	now := time.Now()
	issued := current
	if active.ValidAt(now) {
		if active.RecoveryFrom != digest {
			return empty, domain.ErrRouteStagePermit
		}
	} else {
		p := old
		p.AttemptFence = active.AttemptFence + 1
		p.OperationID = "stage-recover-" + digestBytes([]byte(digest+":"+strconv.FormatUint(p.AttemptFence, 10)))
		p.RecoveryFrom = digest
		p.IssuedAt = now.UTC().Format(time.RFC3339Nano)
		p.ExpiresAt = now.Add(routeStageReceiptRecoveryTTL).UTC().Format(time.RFC3339Nano)
		issued = routeStageRecord{Permit: p, Recovery: &proof, ReleaseRevision: current.ReleaseRevision,
			InputFence: current.InputFence, RequestedTTL: routeStageReceiptRecoveryTTL}
	}
	base, checks, err := s.pinRouteStageWrite(ctx, issued, time.Now())
	if err != nil || rows[2] != nil && rows[2].ModRevision != base.PredecessorRevision {
		return empty, domain.ErrRouteStagePermit
	}
	for i, name := range keys {
		checks.conditions = append(checks.conditions, recordCondition(name, rows[i]))
	}
	checks.conditions = append(checks.conditions, recordCondition(currentHistory, history[0]), recordCondition(currentReceipt, nil))
	p := issued.Permit
	writes := []clientv3.Op{clientv3.OpGet(currentKey)}
	if !p.Equal(active) {
		operationKey := routeStageOperationKey(s.root, scope, p.OperationID)
		raw, err := json.Marshal(issued)
		if err != nil || len(raw) > routeStageRecordLimit {
			return empty, domain.ErrRouteStagePermit
		}
		checks.conditions = append(checks.conditions, recordCondition(operationKey, nil))
		writes = []clientv3.Op{clientv3.OpPut(currentKey, string(raw)), clientv3.OpPut(operationKey, string(raw))}
	}
	conditions, err := compactGuardComparisons(checks.conditions)
	if err != nil || !p.ValidAt(time.Now()) {
		return empty, domain.ErrRouteStagePermit
	}
	result, err := s.txn(ctx).If(conditions...).Then(writes...).Commit()
	if err != nil || !result.Succeeded {
		return empty, domain.ErrRouteStagePermit
	}
	return p, nil
}

// Recovery can acknowledge a past installation and remeasure its local state.
// Only the regular observation path can renew live dependency readiness.
func (s *Store) pinRouteStageWrite(ctx context.Context, issued routeStageRecord, at time.Time) (stagedRouteAssignment, routedDependencyChecks, error) {
	p := issued.Permit
	if p.RecoveryFrom == "" {
		return s.pinRouteStageExecution(ctx, issued, at)
	}
	var empty stagedRouteAssignment
	var missing routedDependencyChecks
	if issued.Recovery == nil {
		return empty, missing, domain.ErrRouteStagePermit
	}
	proof := *issued.Recovery
	old := proof.Receipt.Permit
	digest, err := proof.Digest()
	expires, _ := time.Parse(time.RFC3339Nano, old.ExpiresAt)
	signer, found := s.writer.head.routedSigner(p.Target.Scope)
	if err != nil || digest != p.RecoveryFrom || !found || proof.Verify(old, signer) != nil ||
		old.Assignment != p.Assignment || old.Target != p.Target || old.AttemptFence >= p.AttemptFence ||
		at.Before(expires) || !slices.Equal(old.Prerequisites, p.Prerequisites) {
		return empty, missing, domain.ErrRouteStagePermit
	}
	base, _, checks, err := s.pinRouteStageContext(ctx, issued, at, false)
	if err != nil {
		return empty, missing, err
	}
	artifact, _, err := compiler.VerifyAssignedStagedRoutePermit(base.Projection, p, at)
	if err != nil || !supportsRearmingPFProtection(artifact) {
		return empty, missing, domain.ErrRouteStagePermit
	}
	if _, found := p.LocalProtectionPin(); !found {
		return empty, missing, domain.ErrRouteStagePermit
	}
	keys := []string{routeStageOperationKey(s.root, old.Target.Scope, old.OperationID),
		routeStageReceiptKey(s.root, old.Target.Scope, old.OperationID)}
	view, err := s.txn(ctx).Then(routedDependencyReads(keys)...).Commit()
	if err != nil {
		return empty, missing, err
	}
	rows, err := transactionReads(view.Responses, len(keys))
	if err != nil || !immutableKV(rows[0]) || rows[1] != nil {
		return empty, missing, domain.ErrRouteStagePermit
	}
	previous, valid := readRouteStageRecord(rows[0], s.writer.head)
	if !valid || !previous.Permit.Equal(old) || previous.ReleaseRevision != issued.ReleaseRevision || previous.InputFence != issued.InputFence {
		return empty, missing, domain.ErrRouteStagePermit
	}
	seen := make(map[string]domain.RouteStagePin)
	for _, pin := range p.Prerequisites {
		conflict, err := s.pinGuardDependencyConflict(ctx, p.Assignment, pin, seen, &checks)
		if err != nil || conflict != "" {
			return empty, missing, domain.ErrRouteStagePermit
		}
	}
	for i, key := range keys {
		checks.conditions = append(checks.conditions, recordCondition(key, rows[i]))
	}
	return base, checks, nil
}
