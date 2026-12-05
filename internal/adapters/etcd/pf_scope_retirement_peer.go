package etcd

import (
	"context"
	"encoding/json"
	"reflect"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func pfScopeRetirementPeerKey(root string, scope domain.NodeRecoveryScope) string {
	return routeStageScopeKey(root, scope) + "/retirement-peer"
}

type pfScopeRetirementPeerState struct {
	peer       domain.PFScopeRetirementPeer
	work       domain.PFScopeRetirementWork
	signer     domain.NodeRecoverySigner
	checks     []clientv3.Cmp
	protection *mvccpb.KeyValue
	withdrawal *mvccpb.KeyValue
	issued     *mvccpb.KeyValue
	permitKey  string
}

func (s *Store) pinPFScopeRetirementPeer(ctx context.Context, scope domain.NodeRecoveryScope, cert string) (pfScopeRetirementPeerState, error) {
	var state pfScopeRetirementPeerState
	node, checks, err := s.nodeEnrollmentForCertificate(ctx, cert)
	if err != nil || node.Scope != scope || node.Spec.Platform != domain.NodeEnrollmentOpenWrt || node.CurrentCertificate.SHA256() != cert {
		return state, domain.ErrNodeEnrollmentDenied
	}
	key := pfScopeRetirementPeerKey(s.root, scope)
	reply, err := s.txn(ctx).If(checks...).Then(clientv3.OpGet(key)).Commit()
	if err != nil || !reply.Succeeded {
		return state, domain.ErrNodeEnrollmentDenied
	}
	rows, err := transactionReads(reply.Responses, 1)
	if err != nil {
		return state, err
	}
	index := rows[0]
	if index == nil {
		return state, domain.ErrRouteStageNotIssued
	}
	if !immutableKV(index) || !durableAuthRecord(index, 128) || !sandboxNodeID(string(index.Value)) {
		return state, domain.ErrRouteStagePermit
	}
	workKey := pfScopeRetirementWorkKey(s.root, scope.TenantID, string(index.Value))
	checks = append(checks, recordCondition(key, index), pfScopeNotRetired(s.root, scope))
	reply, err = s.txn(ctx).If(checks...).Then(clientv3.OpGet(workKey)).Commit()
	if err != nil || !reply.Succeeded {
		return state, domain.ErrRouteStagePermit
	}
	rows, err = transactionReads(reply.Responses, 1)
	if err != nil || !samePFRetirementCreation(rows[0], index) || !decodeCanonicalPFRetirement(rows[0].Value, &state.work) ||
		state.work.ID != string(index.Value) || state.work.Scope.TenantID != scope.TenantID || !state.work.Release.Valid() || state.work.Scope == scope {
		return state, domain.ErrRouteStagePermit
	}
	for _, peer := range state.work.Peers {
		if peer.Scope == scope {
			if state.peer.Activation != nil {
				return state, domain.ErrRouteStagePermit
			}
			state.peer = peer
		}
	}
	state.signer = node.ReceiptSigner()
	if state.peer.Activation == nil {
		return state, domain.ErrRouteStagePermit
	}
	activation := state.peer.Activation.Receipt.Permit
	if activation.Target.Scope != scope || activation.Target.Stage != domain.ActivateIngress ||
		activation.Assignment.Release != state.work.Release || state.peer.Activation.Verify(activation, state.signer) != nil {
		return state, domain.ErrRouteStagePermit
	}
	checks = append(checks, recordCondition(workKey, rows[0]))
	markerKey := pfScopeRetirementKey(s.root, state.work.Scope)
	state.permitKey = key + "/permit"
	markerRead := []string{markerKey, routeStageAssignmentKey(s.root, scope), routeStageConfirmedKey(s.root, scope),
		state.permitKey, key + "/protection", key + "/withdrawal"}
	reply, err = s.txn(ctx).If(checks...).Then(routedDependencyReads(markerRead)...).Commit()
	if err != nil || !reply.Succeeded {
		return state, domain.ErrRouteStagePermit
	}
	rows, err = transactionReads(reply.Responses, len(markerRead))
	if err != nil || !samePFRetirementCreation(rows[0], index) {
		return state, domain.ErrRouteStagePermit
	}
	marker, err := readPFScopeRetirementMarker(rows[0], s.root, s.IdentityAuthority())
	if err != nil || marker.WorkID != state.work.ID || marker.Scope != state.work.Scope {
		return state, domain.ErrRouteStagePermit
	}
	state.issued, state.protection, state.withdrawal = rows[3], rows[4], rows[5]
	if state.withdrawal != nil {
		// The completed peer Work remains historical once installation of the
		// next public deployment advances the assignment. An exact completed
		// Work has nothing left to claim, even while the next Work is pending.
		if _, err := readPFRetirementPeerCompletion(index.ModRevision, state.work, state.peer, *state.peer.Activation,
			state.signer, state.protection, state.withdrawal); err != nil {
			return state, err
		}
		return state, nil
	}
	scoped, err := s.enrolledStageSigners(ctx, scope.TenantID, []compiler.StagedRouteScope{stageProjectionScope(scope, "openwrt")}, false)
	if err != nil {
		return state, err
	}
	current, err := scoped.readStagedRouteAssignment(rows[1], scope)
	watermark, ok := readSignedRouteStage(rows[2], scoped.writer.head)
	digest, wantErr := state.peer.Activation.Digest()
	currentDigest, haveErr := watermark.Digest()
	if err != nil || !ok || wantErr != nil || haveErr != nil || current.Assignment != activation.Assignment || currentDigest != digest {
		return state, domain.ErrRouteStagePermit
	}
	for i, name := range markerRead {
		state.checks = append(state.checks, recordCondition(name, rows[i]))
	}
	state.checks = append(state.checks, checks...)
	if scoped.enrollment != nil {
		state.checks = append(state.checks, scoped.enrollment.guards...)
	}
	return state, nil
}

func samePFRetirementCreation(row, index *mvccpb.KeyValue) bool {
	return immutableKV(row) && durableAuthRecord(row, routeStageRecordLimit) && row.CreateRevision == index.CreateRevision
}

func (s *Store) pinPFRetirementPeerInstall(ctx context.Context, scope domain.NodeRecoveryScope, release domain.RouteStageRelease,
	plan *compiler.OpenWrtPolicyCapabilities,
) ([]clientv3.Cmp, error) {
	key := pfScopeRetirementPeerKey(s.root, scope)
	view, err := s.txn(ctx).Then(clientv3.OpGet(key)).Commit()
	if err != nil {
		return nil, err
	}
	rows, err := transactionReads(view.Responses, 1)
	if err != nil {
		return nil, err
	}
	index := rows[0]
	guards := []clientv3.Cmp{recordCondition(key, index)}
	if index == nil {
		if plan != nil && plan.PFRetirement != nil {
			return nil, ErrRoutedDependency
		}
		return guards, nil
	}
	if !immutableKV(index) || !durableAuthRecord(index, 128) {
		return nil, ErrRoutedDependency
	}
	workKey := pfScopeRetirementWorkKey(s.root, scope.TenantID, string(index.Value))
	view, err = s.txn(ctx).If(guards...).Then(clientv3.OpGet(workKey)).Commit()
	if err != nil || !view.Succeeded {
		return nil, ErrRoutedDependency
	}
	rows, err = transactionReads(view.Responses, 1)
	var work domain.PFScopeRetirementWork
	if err != nil || !samePFRetirementCreation(rows[0], index) || !decodeCanonicalPFRetirement(rows[0].Value, &work) ||
		work.ID != string(index.Value) || work.Scope.TenantID != scope.TenantID || release.ResourceID != work.Release.ResourceID ||
		release.Revision <= work.Release.Revision {
		return nil, ErrRoutedDependency
	}
	guards = append(guards, recordCondition(workKey, rows[0]))
	if plan == nil || release.Revision > work.Release.Revision+1 {
		return guards, nil
	}
	if plan.PFRetirement == nil || plan.PFRetirement.Peer.Activation == nil {
		return nil, ErrRoutedDependency
	}
	wanted := plan.PFRetirement
	pinned, pins, err := s.pinPFScopeRetirementSuccessor(ctx, scope, *wanted.Peer.Activation)
	if err != nil || pinned == nil || wanted.WorkID != work.ID || !reflect.DeepEqual(wanted, pinned) {
		return nil, ErrRoutedDependency
	}
	return append(guards, pins...), nil
}

// pinPFScopeRetirementSuccessor is available only to normal successor
// preparation. An indexed but unfinished retirement never falls back to the
// previous native checkpoint. Neither the offline PF nor its last receipt
// can authorize this online OpenWrt baseline.
func (s *Store) pinPFScopeRetirementSuccessor(ctx context.Context, scope domain.NodeRecoveryScope, old domain.SignedRouteStageReceipt,
) (*domain.PFScopeRetirementSuccessor, []clientv3.Cmp, error) {
	key := pfScopeRetirementPeerKey(s.root, scope)
	view, err := s.txn(ctx).Then(clientv3.OpGet(key)).Commit()
	if err != nil {
		return nil, nil, err
	}
	rows, err := transactionReads(view.Responses, 1)
	if err != nil {
		return nil, nil, err
	}
	index := rows[0]
	pins := []clientv3.Cmp{recordCondition(key, index)}
	if index == nil {
		return nil, pins, nil
	}
	if !immutableKV(index) || !durableAuthRecord(index, 128) || !sandboxNodeID(string(index.Value)) {
		return nil, nil, preparationRequired()
	}
	id := string(index.Value)
	names := []string{pfScopeRetirementWorkKey(s.root, scope.TenantID, id), key + "/protection", key + "/withdrawal"}
	view, err = s.txn(ctx).If(pins...).Then(routedDependencyReads(names)...).Commit()
	if err != nil || !view.Succeeded {
		return nil, nil, preparationRequired()
	}
	rows, err = transactionReads(view.Responses, len(names))
	var work domain.PFScopeRetirementWork
	if err != nil || !samePFRetirementCreation(rows[0], index) || !decodeCanonicalPFRetirement(rows[0].Value, &work) ||
		work.ID != id || work.Scope.TenantID != scope.TenantID || work.Scope == scope || !work.Release.Valid() {
		return nil, nil, preparationRequired()
	}
	previous := old.Receipt.Permit.Assignment.Release
	if previous.ResourceID != work.Release.ResourceID || previous.Revision < work.Release.Revision {
		return nil, nil, preparationRequired()
	}
	if previous.Revision > work.Release.Revision {
		return nil, pins, nil // The peer already confirmed a later public deployment.
	}
	if previous != work.Release {
		return nil, nil, preparationRequired()
	}
	var selected domain.PFScopeRetirementPeer
	for _, peer := range work.Peers {
		if peer.Scope == scope {
			if selected.Activation != nil {
				return nil, nil, preparationRequired()
			}
			selected = peer
		}
	}
	worker, err := s.enrolledStageSigners(ctx, scope.TenantID, []compiler.StagedRouteScope{stageProjectionScope(scope, "openwrt")}, false)
	if err != nil {
		return nil, nil, err
	}
	signer, ok := worker.writer.head.routedSigner(scope)
	proof, proofErr := readPFRetirementPeerCompletion(index.ModRevision, work, selected, old, signer, rows[1], rows[2])
	if !ok || proofErr != nil {
		return nil, nil, preparationRequired()
	}
	for i, name := range names {
		pins = append(pins, recordCondition(name, rows[i]))
	}
	markerKey := pfScopeRetirementKey(s.root, work.Scope)
	view, err = s.txn(ctx).If(pins...).Then(clientv3.OpGet(markerKey)).Commit()
	if err != nil || !view.Succeeded {
		return nil, nil, preparationRequired()
	}
	rows, err = transactionReads(view.Responses, 1)
	if err != nil || !samePFRetirementCreation(rows[0], index) {
		return nil, nil, preparationRequired()
	}
	marker, err := readPFScopeRetirementMarker(rows[0], s.root, s.IdentityAuthority())
	if err != nil || marker.WorkID != id || marker.Scope != work.Scope {
		return nil, nil, preparationRequired()
	}
	pins = append(pins, recordCondition(markerKey, rows[0]))
	if worker.enrollment != nil {
		pins = append(pins, worker.enrollment.guards...)
	}
	return proof, pins, nil
}

func readPFRetirementPeerCompletion(indexRevision int64, work domain.PFScopeRetirementWork, peer domain.PFScopeRetirementPeer,
	old domain.SignedRouteStageReceipt, signer domain.NodeRecoverySigner, protection, withdrawal *mvccpb.KeyValue,
) (*domain.PFScopeRetirementSuccessor, error) {
	proof := &domain.PFScopeRetirementSuccessor{WorkID: work.ID, Retired: work.Scope, Peer: peer}
	if !immutableKV(protection) || !immutableKV(withdrawal) || protection.ModRevision <= indexRevision || withdrawal.ModRevision <= protection.ModRevision ||
		!durableAuthRecord(protection, routeStageRecordLimit) || !durableAuthRecord(withdrawal, routeStageRecordLimit) ||
		!decodeCanonicalPFRetirement(protection.Value, &proof.Protection) || !decodeCanonicalPFRetirement(withdrawal.Value, &proof.Withdrawal) ||
		proof.Verify(work.ID, signer.Scope, old, signer) != nil {
		return nil, domain.ErrRouteStageReceipt
	}
	return proof, nil
}

func (state pfScopeRetirementPeerState) next(now time.Time) (domain.PFScopeRetirementPeerPermit, error) {
	var empty domain.PFScopeRetirementPeerPermit
	phase := domain.PFScopeRetirementProtect
	program := state.peer.ProtectionDigest
	protection := ""
	active := state.peer.Activation
	digest, err := active.Digest()
	if err != nil {
		return empty, err
	}
	if state.protection != nil {
		var measured domain.SignedPFScopeRetirementPeerReadback
		if !immutableKV(state.protection) || !durableAuthRecord(state.protection, routeStageRecordLimit) ||
			!decodeCanonicalPFRetirement(state.protection.Value, &measured) {
			return empty, domain.ErrRouteStageReceipt
		}
		at, err := time.Parse(time.RFC3339Nano, measured.Readback.Permit.IssuedAt)
		prior := domain.NewPFScopeRetirementPeerPermit(state.work.ID, active.Receipt.Permit, phase, digest, "", program, at)
		if err != nil || measured.Verify(prior, state.signer) != nil {
			return empty, domain.ErrRouteStageReceipt
		}
		phase, protection, program = domain.PFScopeRetirementWithdraw, digestBytes(state.protection.Value), state.peer.WithdrawalDigest
	}
	if state.withdrawal != nil {
		return empty, domain.ErrRouteStageNotIssued
	}
	p := domain.NewPFScopeRetirementPeerPermit(state.work.ID, active.Receipt.Permit, phase, digest, protection, program, now)
	if !p.ValidAt(now) {
		return empty, domain.ErrRouteStagePermit
	}
	return p, nil
}

// ClaimPFScopeRetirementPeer issues or rechecks the exact pending permit.
// The old public work and both signed watermarks are held constant.
func (s *Store) ClaimPFScopeRetirementPeer(ctx context.Context, scope domain.NodeRecoveryScope, cert string, expected *domain.PFScopeRetirementPeerPermit,
) (domain.PFScopeRetirementPeer, domain.PFScopeRetirementPeerPermit, error) {
	var peer domain.PFScopeRetirementPeer
	var empty domain.PFScopeRetirementPeerPermit
	state, err := s.pinPFScopeRetirementPeer(ctx, scope, cert)
	if err != nil {
		return peer, empty, err
	}
	now := time.Now().UTC()
	next, err := state.next(now)
	if err != nil {
		return peer, empty, err
	}
	writes := []clientv3.Op{clientv3.OpGet(state.permitKey)}
	var issued domain.PFScopeRetirementPeerPermit
	if state.issued != nil && (!durableAuthRecord(state.issued, 4096) || !decodeCanonicalPFRetirement(state.issued.Value, &issued)) {
		return peer, empty, domain.ErrRouteStagePermit
	}
	current := next
	current.IssuedAt, current.ExpiresAt = issued.IssuedAt, issued.ExpiresAt
	if current == issued && issued.ValidAt(now) {
		next = issued
	} else if expected != nil {
		return peer, empty, domain.ErrRouteStagePermit
	} else {
		raw, err := json.Marshal(next)
		if err != nil {
			return peer, empty, err
		}
		writes = []clientv3.Op{clientv3.OpPut(state.permitKey, string(raw))}
	}
	if expected != nil && *expected != next {
		return peer, empty, domain.ErrRouteStagePermit
	}
	checks, err := compactGuardComparisons(state.checks)
	if err != nil {
		return peer, empty, err
	}
	result, err := s.txn(ctx).If(checks...).Then(writes...).Commit()
	if err != nil || !result.Succeeded || !next.ValidAt(time.Now()) {
		return peer, empty, domain.ErrRouteStagePermit
	}
	return state.peer, next, nil
}

func (s *Store) RecordPFScopeRetirementPeer(ctx context.Context, scope domain.NodeRecoveryScope, cert string, signed domain.SignedPFScopeRetirementPeerReadback) error {
	state, err := s.pinPFScopeRetirementPeer(ctx, scope, cert)
	if err != nil {
		return err
	}
	p := signed.Readback.Permit
	observed, err := time.Parse(time.RFC3339Nano, signed.Readback.ObservedAt)
	if err != nil || observed.After(time.Now().Add(5*time.Second)) || signed.Verify(p, state.signer) != nil {
		return domain.ErrRouteStageReceipt
	}
	raw, err := json.Marshal(signed)
	if err != nil {
		return err
	}
	name, old := "protection", state.protection
	if p.Phase == domain.PFScopeRetirementWithdraw {
		name, old = "withdrawal", state.withdrawal
	}
	if old != nil {
		if immutableKV(old) && string(raw) == string(old.Value) {
			return nil
		}
		return domain.ErrRouteStageReceipt
	}
	next, err := state.next(observed)
	if err != nil {
		return err
	}
	next.IssuedAt, next.ExpiresAt = p.IssuedAt, p.ExpiresAt
	var issued domain.PFScopeRetirementPeerPermit
	if !durableAuthRecord(state.issued, 4096) || !decodeCanonicalPFRetirement(state.issued.Value, &issued) || p != issued || p != next {
		return domain.ErrRouteStageReceipt
	}
	checks, err := compactGuardComparisons(state.checks)
	if err != nil {
		return err
	}
	key := pfScopeRetirementPeerKey(s.root, scope) + "/" + name
	result, err := s.txn(ctx).If(checks...).Then(clientv3.OpPut(key, string(raw))).Commit()
	if err != nil || !result.Succeeded {
		return domain.ErrRouteStageReceipt
	}
	return nil
}
