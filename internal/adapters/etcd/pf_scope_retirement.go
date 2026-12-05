package etcd

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strings"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

type pfScopeRetirementState struct {
	preview    domain.NodeRetirementPreview
	work       *domain.PFScopeRetirementWork
	enrollment domain.NodeEnrollment
	assignment domain.RouteStageAssignment
	peers      []domain.PFScopeRetirementPeer
	checks     []clientv3.Cmp
}

func pfScopeRetirementWorkKey(root, tenant, id string) string {
	return root + "/tenants/" + component(tenant) + "/inventory/pf-scope-retirement-work/" + component(id)
}

func (s *Store) PreviewPFScopeRetirement(ctx context.Context, scope domain.NodeRecoveryScope, actor string, auth domain.AuthFencePreconditions,
) (domain.NodeRetirementPreview, *domain.PFScopeRetirementWork, error) {
	state, err := s.readPFScopeRetirement(ctx, scope, actor, auth)
	return state.preview, state.work, err
}

// RetirePFScope commits logical retirement and queues the exact online peer work.
func (s *Store) RetirePFScope(ctx context.Context, request domain.PFScopeRetirementRequest, actor string, auth domain.AuthFencePreconditions,
) (domain.PFScopeRetirementWork, error) {
	var empty domain.PFScopeRetirementWork
	if !request.ValidAt(time.Now()) {
		return empty, controller.ErrInvalidRequest
	}
	for range routeStageCompareAttempts {
		state, err := s.readPFScopeRetirement(ctx, request.Scope, actor, auth)
		if err != nil {
			return empty, err
		}
		if state.work != nil {
			work := *state.work
			if work.ActorID == actor && work.OperationID == request.OperationID && work.PlanDigest == request.PlanDigest &&
				work.Isolation.Method == request.Isolation.Method && work.Isolation.Location == request.Isolation.Location &&
				work.Isolation.IsolatedAt.Equal(request.Isolation.IsolatedAt) {
				return work, nil
			}
			return empty, domain.ErrNodeRetirementChanged
		}
		if state.preview.PlanDigest == "" || len(state.preview.Blockers) != 0 {
			return empty, domain.ErrNodeRetirementBlocked
		}
		if state.preview.PlanDigest != request.PlanDigest {
			return empty, domain.ErrNodeRetirementChanged
		}
		work, committed, err := s.writePFScopeRetirement(ctx, request, actor, state)
		if err != nil {
			return empty, err
		}
		if committed {
			return work, nil
		}
	}
	return empty, domain.ErrNodeRetirementChanged
}

func (s *Store) writePFScopeRetirement(ctx context.Context, request domain.PFScopeRetirementRequest, actor string, state pfScopeRetirementState,
) (domain.PFScopeRetirementWork, bool, error) {
	var empty domain.PFScopeRetirementWork
	workID := "pf-scope-retirement-" + digestBytes([]byte(request.PlanDigest+"\x00"+request.OperationID))
	now := time.Now().UTC()
	work := domain.PFScopeRetirementWork{ID: workID, Scope: request.Scope, ActorID: actor, OperationID: request.OperationID,
		PlanDigest: request.PlanDigest, Isolation: request.Isolation, Release: state.assignment.Release, RetiredAt: now,
		PeerCleanup: "pending", Peers: state.peers}
	marker := pfScopeRetirementMarker{Scope: request.Scope, Authority: s.IdentityAuthority(), AssignmentFence: state.assignment.Fence,
		RetiredFence: state.assignment.Fence + 1, RetiredAt: now, WorkID: work.ID}
	state.enrollment.Disabled = true
	if !state.enrollment.Valid() {
		return empty, false, controller.ErrOutcomeUnknown
	}
	workKey := pfScopeRetirementWorkKey(s.root, request.Scope.TenantID, workID)
	checks, err := compactGuardComparisons(append(state.checks, recordCondition(workKey, nil)))
	if err != nil {
		return empty, false, err
	}
	writes := make([]clientv3.Op, 0, 3)
	for _, record := range []struct {
		key   string
		value any
	}{{pfScopeRetirementKey(s.root, request.Scope), marker},
		{nodeEnrollmentKey(s.root, request.Scope.TenantID, state.enrollment.ID), state.enrollment}, {workKey, work}} {
		encoded, err := json.Marshal(record.value)
		if err != nil {
			return empty, false, controller.ErrOutcomeUnknown
		}
		writes = append(writes, clientv3.OpPut(record.key, string(encoded)))
	}
	for _, peer := range work.Peers {
		key := pfScopeRetirementPeerKey(s.root, peer.Scope)
		checks = append(checks, recordCondition(key, nil))
		writes = append(writes, clientv3.OpPut(key, work.ID))
	}
	result, err := s.txn(ctx).If(checks...).Then(writes...).Commit()
	if err != nil || result == nil {
		return empty, false, controller.ErrOutcomeUnknown
	}
	return work, result.Succeeded, nil
}

func (s *Store) readPFScopeRetirement(ctx context.Context, scope domain.NodeRecoveryScope, actor string, auth domain.AuthFencePreconditions,
) (pfScopeRetirementState, error) {
	state := pfScopeRetirementState{preview: domain.NodeRetirementPreview{Scope: scope}}
	block := func(reason string) (pfScopeRetirementState, error) {
		state.preview.Blockers = []domain.NodeRetirementBlocker{{Reason: reason, Count: 1}}
		return state, nil
	}
	id, ok := strings.CutPrefix(scope.NodeID, "node-")
	if ctx == nil || !domain.ValidNodeRetirementScope(scope) || !ok || !domain.ValidNodeEnrollmentID(id) {
		return state, controller.ErrInvalidRequest
	}
	req, keys, authChecks, err := s.nodeEnrollmentAuthorization(auth, scope.TenantID, actor)
	if err != nil {
		return state, err
	}
	markerKey := pfScopeRetirementKey(s.root, scope)
	enrollmentKey := nodeEnrollmentKey(s.root, scope.TenantID, id)
	rows, err := s.readAuthorizedWorkRanges(ctx, req, keys, nil, []clientv3.Op{clientv3.OpGet(markerKey), clientv3.OpGet(enrollmentKey)})
	if err != nil {
		return state, err
	}
	marker, enrollment := oneWorkListRow(rows[0]), oneWorkListRow(rows[1])
	if enrollment == nil {
		return state, domain.ErrNodeRetirementNotFound
	}
	state.enrollment, err = decodeNodeEnrollment(enrollment, scope.TenantID, id)
	if err != nil {
		return state, err
	}
	if state.enrollment.Scope != scope || state.enrollment.Authority != s.IdentityAuthority() ||
		state.enrollment.Spec.Platform != domain.NodeEnrollmentOPNsense || state.enrollment.CurrentCertificate == nil {
		return state, domain.ErrNodeRetirementNotFound
	}
	state.checks = append(authChecks, recordCondition(enrollmentKey, enrollment), recordCondition(markerKey, marker))
	if marker != nil {
		work, err := s.readPFScopeRetirementWork(ctx, state, marker)
		state.work = work
		return state, err
	}
	if state.enrollment.Disabled {
		return block("already-disabled")
	}
	if slices.ContainsFunc(s.writer.head.RoutedSigners, func(signer domain.NodeRecoverySigner) bool {
		return signer.Scope.TenantID == scope.TenantID && signer.Scope.NodeID == scope.NodeID
	}) || slices.ContainsFunc(s.writer.head.RecoverySigners, func(signer domain.NodeRecoverySigner) bool {
		return signer.Scope.TenantID == scope.TenantID && signer.Scope.NodeID == scope.NodeID
	}) {
		return block("operator-managed")
	}
	var evidencePins []clientv3.Cmp
	state.assignment, evidencePins, err = s.pinPFClaimForRetirement(ctx, scope)
	if errors.Is(err, domain.ErrPFContinuationInactive) {
		return block("no-expired-unresolved-activation")
	}
	if err != nil {
		return state, err
	}
	other, revision, err := s.scanRetirementNodeScopes(ctx, scope)
	if err != nil {
		return state, err
	}
	if other != "" {
		state.preview.Blockers = []domain.NodeRetirementBlocker{{Reason: "other-active-scope", Count: 1, IDs: []string{other}}}
		return state, nil
	}
	// Pin the public plan separately from the signed PF-local continuation.
	a := state.assignment
	r := a.Release
	public, err := s.pinRoutedRelease(ctx, stagedReleaseKeys(s.root, scope.TenantID, r), r.Revision,
		r.InputGeneration, scope.TenantID, r.ResourceID, r.WorkID, r.PlanHash, r.ArtifactDigest)
	if err != nil {
		return state, err
	}
	state.peers, err = compiler.PFScopeRetirementPeers(public.raw, scope, r.PlanHash)
	if err != nil {
		return block("peer-projection-unverified")
	}
	state.checks = append(state.checks, evidencePins...)
	state.checks = append(state.checks, public.conditions...)
	policy := controller.AtomicCommit{TenantID: scope.TenantID, ResourceID: r.ResourceID, ActorID: actor,
		ExpectedRevision: r.Revision, AuthorizationFence: auth}
	for i := range state.peers {
		peer := &state.peers[i]
		prior, proof, guards, err := s.pinMeshInstalledPreparation(ctx, policy, peer.Scope, compiler.RoutePlatformOpenWrt, state.checks)
		if err != nil || prior.OpenWrt == nil || proof.Receipt.Permit.Assignment.Release != r {
			return block("peer-native-predecessor-unverified")
		}
		peer.Activation = &proof
		state.checks = append(guards, pfScopeNotRetired(s.root, peer.Scope))
	}
	nodePrefix := s.retirementNodePrefix(scope)
	state.checks = append(state.checks, clientv3.Compare(clientv3.ModRevision(nodePrefix), "<", revision+1).WithPrefix())
	pin, err := json.Marshal(struct {
		Enrollment string
		Actor      string
		Auth       domain.AuthFencePreconditions
		Assignment domain.RouteStageAssignment
		Peers      []domain.PFScopeRetirementPeer
	}{digestBytes(enrollment.Value), actor, auth, a, state.peers})
	if err != nil {
		return state, controller.ErrOutcomeUnknown
	}
	state.preview.PlanDigest = digestBytes(append([]byte("switchyard.pf-scope-retirement.v1\x00"), pin...))
	return state, nil
}

func (s *Store) pinPFClaimForRetirement(ctx context.Context, scope domain.NodeRecoveryScope,
) (domain.RouteStageAssignment, []clientv3.Cmp, error) {
	var empty domain.RouteStageAssignment
	worker, err := s.enrolledStageSigners(ctx, scope.TenantID, []compiler.StagedRouteScope{stageProjectionScope(scope, "opnsense")}, true)
	if err != nil {
		return empty, nil, err
	}
	rollback, err := worker.pinPFContinuationRollbackState(ctx, scope, true)
	if err != nil {
		return empty, nil, err
	}
	if rollback.head.Fence == math.MaxUint64 {
		return empty, nil, domain.ErrPFContinuationInactive
	}
	receiptKey := routeStageReceiptKey(s.root, scope, rollback.interrupted.OperationID)
	checks := append(rollback.observation.checks.conditions, recordCondition(receiptKey, nil))
	if worker.enrollment != nil {
		checks = append(checks, worker.enrollment.guards...)
	}
	return rollback.head, checks, nil
}

func (s *Store) retirementNodePrefix(scope domain.NodeRecoveryScope) string {
	return s.root + "/tenants/" + component(scope.TenantID) + "/nodes/" + component(scope.NodeID) + "/namespaces/"
}

func (s *Store) scanRetirementNodeScopes(ctx context.Context, scope domain.NodeRecoveryScope) (string, int64, error) {
	prefix := s.retirementNodePrefix(scope)
	view, err := s.txn(ctx).Then(clientv3.OpGet(prefix, clientv3.WithPrefix(), clientv3.WithKeysOnly(), clientv3.WithLimit(maxInventoryCatalogRecords+1))).Commit()
	if err != nil || view == nil || view.Header == nil || view.Header.Revision <= 0 || view.Header.Revision == math.MaxInt64 || len(view.Responses) != 1 {
		return "", 0, controller.ErrOutcomeUnknown
	}
	rows := view.Responses[0].GetResponseRange()
	if rows == nil || rows.More || len(rows.Kvs) > maxInventoryCatalogRecords {
		return "", 0, controller.ErrOutcomeUnknown
	}
	for _, row := range rows.Kvs {
		key := string(row.Key)
		if strings.HasPrefix(key, prefix+component(scope.NamespaceID)+"/") {
			continue
		}
		if strings.HasSuffix(key, "/route-stages/assignment") || strings.HasSuffix(key, "/opnsense-current") || strings.HasSuffix(key, "/opnsense-confirmed") {
			namespace, _, _ := strings.Cut(strings.TrimPrefix(key, prefix), "/")
			return namespace, view.Header.Revision, nil
		}
	}
	return "", view.Header.Revision, nil
}

func (s *Store) readPFScopeRetirementWork(ctx context.Context, state pfScopeRetirementState, row *mvccpb.KeyValue) (*domain.PFScopeRetirementWork, error) {
	marker, err := readPFScopeRetirementMarker(row, s.root, s.IdentityAuthority())
	if err != nil || !state.enrollment.Disabled {
		return nil, controller.ErrOutcomeUnknown
	}
	key := pfScopeRetirementWorkKey(s.root, marker.Scope.TenantID, marker.WorkID)
	result, err := s.txn(ctx).If(state.checks...).Then(clientv3.OpGet(key)).Commit()
	if err != nil || result == nil || !result.Succeeded {
		return nil, controller.ErrOutcomeUnknown
	}
	rows, err := transactionReads(result.Responses, 1)
	if err != nil || !durableAuthRecord(rows[0], routeStageRecordLimit) || !immutableKV(rows[0]) || rows[0].CreateRevision != row.CreateRevision {
		return nil, controller.ErrOutcomeUnknown
	}
	var work domain.PFScopeRetirementWork
	if !decodeCanonicalPFRetirement(rows[0].Value, &work) || work.ID != marker.WorkID || work.Scope != marker.Scope ||
		!work.RetiredAt.Equal(marker.RetiredAt) || !work.Isolation.ValidAt(work.RetiredAt) ||
		!sandboxNodeID(work.ActorID) || !sandboxNodeID(work.OperationID) || !validDigest(work.PlanDigest) || !work.Release.Valid() ||
		work.PeerCleanup != "pending" || len(work.Peers) == 0 {
		return nil, controller.ErrOutcomeUnknown
	}
	var names []string
	for _, peer := range work.Peers {
		prefix := pfScopeRetirementPeerKey(s.root, peer.Scope)
		names = append(names, prefix+"/protection", prefix+"/withdrawal")
	}
	result, err = s.txn(ctx).If(state.checks...).Then(routedDependencyReads(names)...).Commit()
	if err != nil || !result.Succeeded {
		return nil, controller.ErrOutcomeUnknown
	}
	rows, err = transactionReads(result.Responses, len(names))
	if err != nil {
		return nil, controller.ErrOutcomeUnknown
	}
	protected, withdrawn := 0, 0
	for i, peer := range work.Peers {
		for phase, entry := range rows[2*i : 2*i+2] {
			if entry == nil {
				continue
			}
			var signed domain.SignedPFScopeRetirementPeerReadback
			if !immutableKV(entry) || !durableAuthRecord(entry, routeStageRecordLimit) ||
				!decodeCanonicalPFRetirement(entry.Value, &signed) || signed.Readback.Permit.WorkID != work.ID || signed.Readback.Permit.Peer != peer.Scope {
				return nil, controller.ErrOutcomeUnknown
			}
			if phase == 0 {
				protected++
			} else {
				withdrawn++
			}
		}
	}
	if withdrawn == len(work.Peers) && protected == len(work.Peers) {
		work.PeerCleanup = "confirmed"
	} else if protected == len(work.Peers) {
		work.PeerCleanup = "protected"
	}
	return &work, nil
}
