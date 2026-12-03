package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func routeStageGuardKey(root string, protection domain.RouteStageIdentity, fence uint64) string {
	return routeStageGenerationKey(root, protection.Scope, fence) + "/guard-observations/" + component(protection.StepID)
}

type recordedGuardStage struct {
	proof  domain.SignedRouteStageReceipt
	ready  *mvccpb.KeyValue
	issued routeStageRecord
	checks routedDependencyChecks
}

func (s *Store) readRecordedGuardStage(ctx context.Context, permit domain.RouteStagePermit, expect *mvccpb.KeyValue) (recordedGuardStage, error) {
	var empty recordedGuardStage
	scope := permit.Target.Scope
	keys := []string{routeStageReadyKey(s.root, permit.Target, permit.Assignment.Fence), routeStageReceiptKey(s.root, scope, permit.OperationID),
		routeStagePermitKey(s.root, permit.Target), routeStageOperationKey(s.root, scope, permit.OperationID)}
	view, err := s.txn(ctx).Then(routedDependencyReads(keys)...).Commit()
	if err != nil {
		return empty, err
	}
	rows, err := transactionReads(view.Responses, len(keys))
	if err != nil || !sameDurableAssignment(rows[0], rows[1]) || !sameDurableAssignment(rows[2], rows[3]) ||
		rows[1].ModRevision <= rows[3].ModRevision || !sameDurableAssignment(expect, rows[0]) {
		return empty, domain.ErrRouteStageObservation
	}
	proof, valid := readSignedRouteStage(rows[1], s.writer.head)
	issued, known := readRouteStageRecord(rows[3], s.writer.head)
	if !valid || !known || !proof.Receipt.Permit.Equal(permit) || !issued.Permit.Equal(permit) {
		return empty, domain.ErrRouteStageObservation
	}
	result := recordedGuardStage{proof: proof, ready: rows[0], issued: issued}
	for i, key := range keys {
		result.checks.conditions = append(result.checks.conditions, recordCondition(key, rows[i]))
	}
	return result, nil
}

type pinnedRouteStageGuard struct {
	protection recordedGuardStage
	activation recordedGuardStage
	pin        domain.RouteStagePin
	sample     *mvccpb.KeyValue
	key        string
	checks     routedDependencyChecks
}

// Find both original receipts through the current installation watermark.
// Neither reading this native guard nor admitting the result requires its
// successor activation's transitive readiness.
func (s *Store) pinRouteStageGuard(ctx context.Context, target domain.RouteStageIdentity) (pinnedRouteStageGuard, error) {
	var empty pinnedRouteStageGuard
	if s == nil || s.writer == nil || ctx == nil || !target.Valid() || !target.SupportsRouteGuard() || target.Stage != domain.ProtectIngress {
		return empty, domain.ErrRouteStageObservation
	}
	watermarkKey := routeStageConfirmedKey(s.root, target.Scope)
	view, err := s.txn(ctx).Then(clientv3.OpGet(watermarkKey)).Commit()
	if err != nil {
		return empty, err
	}
	rows, err := transactionReads(view.Responses, 1)
	if err != nil {
		return empty, err
	}
	return s.pinRouteStageGuardWatermark(ctx, target, watermarkKey, rows[0])
}

func (s *Store) pinRouteStageGuardWatermark(ctx context.Context, target domain.RouteStageIdentity, watermarkKey string, watermark *mvccpb.KeyValue) (pinnedRouteStageGuard, error) {
	proof, valid := readSignedRouteStage(watermark, s.writer.head)
	permit := proof.Receipt.Permit
	pin, found := permit.LocalProtectionPin()
	if !valid || !found || permit.Target.Scope != target.Scope || !permit.Target.SupportsRouteGuard() ||
		permit.Target.Stage != domain.ActivateIngress ||
		permit.Assignment.PredecessorDigest == "" && (permit.Assignment.Fence != 1 || permit.Assignment.ExpectedRevision != 0) ||
		pin.Identity != target {
		return pinnedRouteStageGuard{}, domain.ErrRouteStageObservation
	}
	return s.pinRouteStageGuardRecords(ctx, watermarkKey, watermark, permit, pin)
}

func (s *Store) pinRouteStageGuardRecords(ctx context.Context, watermarkKey string, watermark *mvccpb.KeyValue, permit domain.RouteStagePermit,
	pin domain.RouteStagePin,
) (pinnedRouteStageGuard, error) {
	var empty pinnedRouteStageGuard
	key := routeStageGuardKey(s.root, pin.Identity, pin.AssignmentFence)
	rows, err := s.txn(ctx).Then(clientv3.OpGet(routeStageReadyKey(s.root, pin.Identity, pin.AssignmentFence)), clientv3.OpGet(key)).Commit()
	if err != nil {
		return empty, err
	}
	items, err := transactionReads(rows.Responses, 2)
	if err != nil {
		return empty, err
	}
	held, valid := readSignedRouteStage(items[0], s.writer.head)
	hold := held.Receipt.Permit
	if !valid || hold.Target != pin.Identity || hold.Assignment != permit.Assignment ||
		hold.AttemptFence != pin.AttemptFence || hold.Assignment.Fence != pin.AssignmentFence ||
		items[0].ModRevision != pin.ReadyRevision || digestBytes(items[0].Value) != pin.ReceiptDigest {
		return empty, domain.ErrRouteStageObservation
	}
	protection, err := s.readRecordedGuardStage(ctx, hold, items[0])
	if err != nil {
		return empty, err
	}
	activation, err := s.readRecordedGuardStage(ctx, permit, watermark)
	if err != nil {
		return empty, err
	}
	checks := routedDependencyChecks{conditions: []clientv3.Cmp{recordCondition(watermarkKey, watermark), recordCondition(key, items[1])}}
	checks.add(protection.checks)
	checks.add(activation.checks)
	return pinnedRouteStageGuard{protection: protection, activation: activation, pin: pin, sample: items[1], key: key, checks: checks}, nil
}

func (s *Store) ClaimRouteStageGuardObservation(ctx context.Context, supplied domain.SignedRouteStageReceipt) ([]byte, error) {
	permit := supplied.Receipt.Permit
	pin, found := permit.LocalProtectionPin()
	if !found || !permit.Valid() || permit.Target.Stage != domain.ActivateIngress {
		return nil, domain.ErrRouteStageObservation
	}
	state, err := s.pinRouteStageGuard(ctx, pin.Identity)
	raw, encodeErr := json.Marshal(supplied)
	if err != nil || encodeErr != nil || !bytes.Equal(raw, state.activation.ready.Value) {
		return nil, domain.ErrRouteStageObservation
	}
	base, checks, err := s.pinRouteStageGuardContext(ctx, state)
	if err != nil {
		return nil, err
	}
	view, err := s.txn(ctx).If(checks.conditions...).Then(clientv3.OpGet(state.key)).Commit()
	if err != nil || !view.Succeeded {
		return nil, domain.ErrRouteStageObservation
	}
	return base.Projection, nil
}

func (s *Store) RecordRouteStageGuardObservation(ctx context.Context, signed domain.SignedRouteStageGuardObservation) error {
	o := signed.Observation
	if s == nil || s.writer == nil || ctx == nil {
		return domain.ErrRouteStageObservation
	}
	signer, found := s.writer.head.routedSigner(o.Protection.Scope)
	if !found || signed.Verify(signer) != nil {
		return domain.ErrRouteStageObservation
	}
	raw, err := json.Marshal(signed)
	if err != nil || len(raw) > routeStageObservationLimit {
		return domain.ErrRouteStageObservation
	}
	state, err := s.pinRouteStageGuard(ctx, o.Protection)
	if err != nil || !o.Matches(state.protection.proof, state.activation.proof, state.pin) {
		return domain.ErrRouteStageObservation
	}
	_, checks, err := s.pinRouteStageGuardContext(ctx, state)
	if err != nil {
		return err
	}
	write := clientv3.OpPut(state.key, string(raw))
	if state.sample != nil {
		previous, err := s.readRouteStageGuardObservation(state)
		if err != nil {
			return err
		}
		old, _ := time.Parse(time.RFC3339Nano, previous.ObservedAt)
		at, _ := time.Parse(time.RFC3339Nano, o.ObservedAt)
		if bytes.Equal(raw, state.sample.Value) {
			write = clientv3.OpGet(state.key)
		} else if !at.After(old) {
			return domain.ErrRouteStageObservation
		}
	}
	if _, fresh := routeStageFreshness(o.ObservedAt, time.Now()); !fresh {
		return domain.ErrRouteStageObservation
	}
	written, err := s.txn(ctx).If(checks.conditions...).Then(write).Commit()
	if err != nil || !written.Succeeded {
		return domain.ErrRouteStageObservation
	}
	return nil
}

func (s *Store) pinRouteStageGuardContext(ctx context.Context, state pinnedRouteStageGuard) (stagedRouteAssignment, routedDependencyChecks, error) {
	at, _ := time.Parse(time.RFC3339Nano, state.activation.proof.Receipt.ObservedAt)
	base, _, checks, err := s.pinRouteStageContext(ctx, state.activation.issued, at, false)
	checks.add(state.checks)
	return base, checks, err
}

func (s *Store) readRouteStageGuardObservation(state pinnedRouteStageGuard) (domain.RouteStageGuardObservation, error) {
	var signed domain.SignedRouteStageGuardObservation
	signer, found := s.writer.head.routedSigner(state.pin.Identity.Scope)
	if !found || !durableAuthRecord(state.sample, routeStageObservationLimit) ||
		state.sample.CreateRevision <= state.activation.ready.ModRevision || decode(state.sample.Value, &signed) != nil ||
		signed.Verify(signer) != nil || !signed.Observation.Matches(state.protection.proof, state.activation.proof, state.pin) {
		return domain.RouteStageGuardObservation{}, domain.ErrRouteStageObservation
	}
	return signed.Observation, nil
}

func (s *Store) routeStageGuardFreshness(ctx context.Context, hold domain.SignedRouteStageReceipt, ready *mvccpb.KeyValue,
	observedAt string, projection []byte,
) (string, routedDependencyChecks, error) {
	var checks routedDependencyChecks
	permit := hold.Receipt.Permit
	target := permit.Target
	watermarkKey := routeStageConfirmedKey(s.root, target.Scope)
	view, err := s.txn(ctx).Then(clientv3.OpGet(watermarkKey)).Commit()
	if err != nil {
		return "", checks, err
	}
	rows, err := transactionReads(view.Responses, 1)
	if err != nil {
		return "", checks, err
	}
	prior, valid := readSignedRouteStage(rows[0], s.writer.head)
	assignment := permit.Assignment
	if !valid || prior.Receipt.Permit.Assignment != assignment {
		if !s.stagePredecessorMatches(ctx, assignment, rows[0]) {
			return "", checks, domain.ErrRouteStageObservation
		}
		checks.conditions = []clientv3.Cmp{recordCondition(watermarkKey, rows[0])}
		if target.Platform == string(compiler.RoutePlatformOPNsense) {
			artifact, _, err := compiler.VerifyStagedRouteNodeArtifact(projection, target.Scope.TenantID,
				stageProjectionScope(target.Scope, target.Platform), domain.ProtectIngress, assignment.Release.PlanHash)
			if err != nil {
				return "", checks, err
			}
			if supportsRearmingPFProtection(artifact) {
				// A native pending hold can roll back at its deadline even
				// while the last successful observation is otherwise fresh.
				expiry, _ := time.Parse(time.RFC3339Nano, permit.ExpiresAt)
				issued, _ := time.Parse(time.RFC3339Nano, permit.IssuedAt)
				checks.protectionEnds = expiry.Truncate(time.Second)
				if bound := issued.Add(scheduledRouteStageTTL); bound.Before(checks.protectionEnds) {
					checks.protectionEnds = bound
				}
				checks.expiresAt = checks.protectionEnds
				if !checks.fresh() {
					return "", checks, ErrRoutedDependency
				}
			}
		}
		return observedAt, checks, nil
	}
	state, err := s.pinRouteStageGuardWatermark(ctx, target, watermarkKey, rows[0])
	if err != nil || !sameDurableAssignment(ready, state.protection.ready) {
		return "", checks, domain.ErrRouteStageObservation
	}
	if state.sample == nil {
		return observedAt, state.checks, nil
	}
	sample, err := s.readRouteStageGuardObservation(state)
	return sample.ObservedAt, state.checks, err
}
