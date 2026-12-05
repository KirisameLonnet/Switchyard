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

// pinPFContinuationPeerObservation refreshes an existing OpenWrt activation
// or the exact return preparation that activation consumed. Installation
// claims, permits and new receipts use the current dependency graph.
func (s *Store) pinPFContinuationPeerObservation(ctx context.Context, issued routeStageRecord, confirmed *mvccpb.KeyValue, verifiedAt time.Time,
) (stagedRouteAssignment, routedDependencyChecks, error) {
	var empty stagedRouteAssignment
	var checks routedDependencyChecks
	p := issued.Permit
	if p.Target.Platform != string(compiler.RoutePlatformOpenWrt) ||
		p.Target.Stage != domain.ActivateIngress && p.Target.Stage != domain.PrepareReturn ||
		p.Assignment.PFContinuation != (domain.PFRouteContinuation{}) {
		return empty, checks, domain.ErrRouteStageObservation
	}
	base, op, checks, err := s.pinRouteStageContext(ctx, issued, verifiedAt, false)
	if err != nil {
		return empty, checks, err
	}
	if p.Target.Stage == domain.PrepareReturn {
		activation, err := s.pinOpenWrtActivatedReturn(ctx, p, confirmed)
		if err != nil {
			return empty, routedDependencyChecks{}, err
		}
		checks.add(activation)
	}
	seen := make(map[string]domain.RouteStagePin)
	matched := false
	retained := func(pin domain.RouteStagePin) (routedDependencyChecks, bool) {
		if pin.Identity.Platform != string(compiler.RoutePlatformOPNsense) || pin.Identity.Scope == p.Target.Scope {
			return routedDependencyChecks{}, false
		}
		proof, err := s.pinArchivedPFDependencyForPeer(ctx, p.Assignment.Release, pin)
		if err != nil {
			return routedDependencyChecks{}, false
		}
		matched = true
		return proof, true
	}
	for i, dependency := range op.Prerequisites {
		pin := p.Prerequisites[i]
		if _, err := s.pinRouteStageDependencyForObservation(ctx, p.Assignment, dependency.Identity(p.Target.Scope.TenantID),
			&pin, seen, &checks, false, retained); err != nil {
			return empty, routedDependencyChecks{}, err
		}
	}
	if !matched {
		return empty, routedDependencyChecks{}, domain.ErrRouteStageObservation
	}
	return base, checks, nil
}

func (s *Store) pinOpenWrtActivatedReturn(ctx context.Context, permit domain.RouteStagePermit, ready *mvccpb.KeyValue) (routedDependencyChecks, error) {
	var empty routedDependencyChecks
	if !durableAuthRecord(ready, routeStageRecordLimit) {
		return empty, domain.ErrRouteStageObservation
	}
	current, err := s.CurrentRouteStage(ctx, permit.Target.Scope, domain.ActivateIngress)
	pin := domain.RouteStagePin{Identity: permit.Target, AssignmentFence: permit.Assignment.Fence, AttemptFence: permit.AttemptFence,
		ReceiptDigest: digestBytes(ready.Value), ReadyRevision: ready.ModRevision}
	if err != nil || !current.Recorded || !retainedOpenWrtReturnMatches(current.Permit, permit, pin) {
		return empty, domain.ErrRouteStageObservation
	}
	active, err := s.pinRouteStageObservation(ctx, current.Permit.Target, current.Permit.OperationID, false)
	if err != nil || active.conflict != nil || !active.proof.Receipt.Permit.Equal(current.Permit) {
		return empty, domain.ErrRouteStageObservation
	}
	return active.checks, nil
}

func retainedOpenWrtReturnMatches(active, prepared domain.RouteStagePermit, pin domain.RouteStagePin) bool {
	return active.Target.Platform == string(compiler.RoutePlatformOpenWrt) && active.Target.Stage == domain.ActivateIngress &&
		prepared.Target.Platform == active.Target.Platform && prepared.Target.Stage == domain.PrepareReturn &&
		active.Assignment == prepared.Assignment && active.Target.Scope == prepared.Target.Scope &&
		pin.Identity == prepared.Target && pin.AssignmentFence == prepared.Assignment.Fence && pin.AttemptFence == prepared.AttemptFence &&
		slices.Contains(active.Prerequisites, pin)
}

func (s *Store) pinArchivedPFDependencyForPeer(ctx context.Context, public domain.RouteStageRelease, pin domain.RouteStagePin,
) (routedDependencyChecks, error) {
	var empty routedDependencyChecks
	target := pin.Identity
	scope := target.Scope
	key, watermarkKey := routeStageAssignmentKey(s.root, scope), routeStageConfirmedKey(s.root, scope)
	activeScope := pfScopeNotRetired(s.root, scope)
	view, err := s.txn(ctx).If(activeScope).Then(clientv3.OpGet(key), clientv3.OpGet(watermarkKey)).Commit()
	if err != nil {
		return empty, err
	}
	if !view.Succeeded {
		return empty, ErrRoutedDependency
	}
	rows, err := transactionReads(view.Responses, 2)
	if err != nil {
		return empty, err
	}
	current, err := s.readStagedRouteAssignment(rows[0], scope)
	a := current.Assignment
	if err != nil || a.Release != public || a.PFContinuation == (domain.PFRouteContinuation{}) || a.Fence <= pin.AssignmentFence {
		return empty, ErrRoutedDependency
	}
	intent, err := s.readPFContinuationIntent(ctx, scope)
	if err != nil || intent.intent.Assignment.Assignment != a {
		return empty, ErrRoutedDependency
	}
	mesh, checks, err := s.pinPFContinuationPublications(ctx, intent)
	if err != nil || compiler.VerifyPFContinuationPublicProjection(mesh.raw, current.Projection, a) != nil {
		return empty, ErrRoutedDependency
	}
	active, signed := readSignedRouteStage(rows[1], s.writer.head)
	permit := active.Receipt.Permit
	if !signed || permit.Assignment.Release != public || permit.Target.Scope != scope ||
		permit.Target.Stage != domain.ActivateIngress ||
		permit.Assignment != a && !s.stagePredecessorMatches(ctx, a, rows[1]) {
		return empty, ErrRoutedDependency
	}
	oldProjection, err := compiler.ProjectStagedRouteNodeArtifact(mesh.raw, scope.TenantID,
		stageProjectionScope(scope, target.Platform), public.PlanHash)
	if err != nil {
		return empty, ErrRoutedDependency
	}
	_, operation, err := compiler.VerifyStagedRouteNodeArtifact(oldProjection, scope.TenantID,
		stageProjectionScope(scope, target.Platform), target.Stage, public.PlanHash)
	if err != nil || operation.Local.Identity(scope.TenantID) != target {
		return empty, ErrRoutedDependency
	}
	historyKey := routeStageAssignmentHistory(s.root, a)
	readyKey := routeStageReadyKey(s.root, target, pin.AssignmentFence)
	conflictKey := routeStageConflictKey(s.root, permit.Target, permit.Assignment.Fence)
	activeReceiptKey := routeStageReceiptKey(s.root, scope, permit.OperationID)
	checks.conditions = append(checks.conditions, activeScope, recordCondition(key, rows[0]), recordCondition(watermarkKey, rows[1]))
	view, err = s.txn(ctx).If(checks.conditions...).Then(clientv3.OpGet(historyKey), clientv3.OpGet(readyKey),
		clientv3.OpGet(conflictKey), clientv3.OpGet(activeReceiptKey)).Commit()
	if err != nil || !view.Succeeded {
		return empty, ErrRoutedDependency
	}
	old, err := transactionReads(view.Responses, 4)
	if err != nil || old[2] != nil || !sameDurableAssignment(rows[1], old[3]) || !stagedAssignmentMatchesHistory(rows[0], old[0]) ||
		!durableAuthRecord(old[1], routeStageRecordLimit) || old[1].ModRevision != pin.ReadyRevision || digestBytes(old[1].Value) != pin.ReceiptDigest {
		return empty, ErrRoutedDependency
	}
	archived, signed := readSignedRouteStage(old[1], s.writer.head)
	b := archived.Receipt.Permit
	if !signed || b.Assignment.Release != public || b.Assignment.PFContinuation != (domain.PFRouteContinuation{}) ||
		b.Assignment.ProjectedArtifactDigest != digestBytes(oldProjection) || b.Target != target ||
		b.Assignment.Fence != pin.AssignmentFence || b.AttemptFence != pin.AttemptFence {
		return empty, ErrRoutedDependency
	}
	receiptKey := routeStageReceiptKey(s.root, scope, b.OperationID)
	view, err = s.txn(ctx).If(recordCondition(readyKey, old[1])).Then(clientv3.OpGet(receiptKey)).Commit()
	if err != nil || !view.Succeeded {
		return empty, ErrRoutedDependency
	}
	receipt, err := transactionReads(view.Responses, 1)
	if err != nil || !sameDurableAssignment(old[1], receipt[0]) {
		return empty, ErrRoutedDependency
	}
	checks.conditions = append(checks.conditions, recordCondition(historyKey, old[0]), recordCondition(readyKey, old[1]),
		recordCondition(conflictKey, nil), recordCondition(activeReceiptKey, old[3]), recordCondition(receiptKey, receipt[0]))
	return checks, nil
}
