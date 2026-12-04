//go:build linux

package etcd

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func TestIsolatedPFReleaseKeepsDownstreamReceiptAcrossProtectionAttempts(t *testing.T) {
	t.Run("first release", func(t *testing.T) { verifyPFProtectionHistory(t, false) })
	t.Run("successor", func(t *testing.T) { verifyPFProtectionHistory(t, true) })
}

func verifyPFProtectionHistory(t *testing.T, successor bool) {
	t.Helper()
	f := newInventoryAuthorityFixture(t)
	pf := f.scope.NodeRecoveryScope
	wrt := domain.NodeRecoveryScope{TenantID: pf.TenantID, NodeID: "terminal", NamespaceID: "root"}
	signer, _ := f.head.routedSigner(pf)
	signer.Scope = wrt
	f.store.writer.head.RoutedSigners = append(f.store.writer.head.RoutedSigners, signer)
	raw, _, hash := preparedPFStageTestProjection(t, pf, netip.MustParsePrefix("192.0.2.3/32"))
	digest := strings.Repeat("a", 64)
	assignment := domain.RouteStageAssignment{Scope: pf, Platform: "opnsense", AuthorityID: f.head.AuthorityID,
		Epoch: f.head.Epoch, AuthorityGeneration: f.head.Generation, Fence: 1,
		ProjectedArtifactDigest: digestBytes(raw), Release: domain.RouteStageRelease{ResourceID: "policy",
			WorkID: "work-" + digest, Revision: 1, InputGeneration: 1, PlanHash: hash, ArtifactDigest: digest}}
	if successor {
		assignment.Fence, assignment.ExpectedRevision, assignment.PredecessorDigest = 2, 1, digest
		assignment.Release.Revision, assignment.Release.InputGeneration = 2, 2
	}
	_, step, err := compiler.VerifyStagedRouteNodeArtifact(raw, pf.TenantID, stageProjectionScope(pf, assignment.Platform), domain.ProtectIngress, hash)
	if err != nil {
		t.Fatal(err)
	}
	before := time.Now().UTC().Add(-time.Minute)
	hold := domain.RouteStagePermit{SchemaVersion: domain.RouteStagePermitVersion, Assignment: assignment,
		Target: step.Local.Identity(pf.TenantID), AttemptFence: 2, IssuedAt: before.Format(time.RFC3339Nano),
		ExpiresAt: before.Add(24 * time.Second).Format(time.RFC3339Nano)}
	hold.OperationID = scheduledRouteStageID(assignment, hold.Target, hold.AttemptFence)
	encode := func(value any) string { return string(reverseDevicePolicyJSON(t, value)) }
	sign := func(permit domain.RouteStagePermit) domain.SignedRouteStageReceipt {
		t.Helper()
		proof, err := domain.SignRouteStageReceipt(domain.RouteStageReceipt{SchemaVersion: domain.RouteStageReceiptVersion,
			Permit: permit, ObservedAt: permit.IssuedAt, ObservationDigest: digest, JournalDigest: digest}, f.signing)
		if err != nil {
			t.Fatal(err)
		}
		return proof
	}
	oldPermitKey := routeStageOperationKey(f.root, pf, hold.OperationID)
	oldReceiptKey := routeStageReceiptKey(f.root, pf, hold.OperationID)
	record := stagedRouteAssignment{Assignment: assignment, Projection: raw}
	if successor {
		record.PredecessorOperation, record.PredecessorRevision = "v1-activation", 1
	}
	if _, err := f.primary.Txn(f.ctx).Then(
		clientv3.OpPut(routeStageAssignmentKey(f.root, pf), encode(record)),
		clientv3.OpPut(oldPermitKey, encode(routeStageRecord{Permit: hold, ReleaseRevision: 1, InputFence: digest, RequestedTTL: time.Minute})),
	).Commit(); err != nil {
		t.Fatal(err)
	}
	oldBytes := encode(sign(hold))
	oldProof, err := f.primary.Put(f.ctx, oldReceiptKey, oldBytes)
	if err != nil {
		t.Fatal(err)
	}
	oldPin := domain.RouteStagePin{Identity: hold.Target, AssignmentFence: assignment.Fence,
		AttemptFence: hold.AttemptFence, ReadyRevision: oldProof.Header.Revision, ReceiptDigest: digestBytes([]byte(oldBytes))}
	consumer := hold
	consumer.Assignment.Scope, consumer.Assignment.Platform = wrt, "openwrt"
	consumer.Target = domain.RouteStageIdentity{Scope: wrt, Platform: "openwrt", StepID: digest, Stage: domain.ActivateIngress, ProgramDigest: digest}
	consumer.OperationID = "downstream-activation"
	consumer.Prerequisites = []domain.RouteStagePin{oldPin}
	readyKey := routeStageReadyKey(f.root, consumer.Target, consumer.Assignment.Fence)
	receiptKey := routeStageReceiptKey(f.root, wrt, consumer.OperationID)
	proof := encode(sign(consumer))
	if _, err := f.primary.Txn(f.ctx).Then(clientv3.OpPut(readyKey, proof), clientv3.OpPut(receiptKey, proof)).Commit(); err != nil {
		t.Fatal(err)
	}
	view, err := f.primary.Txn(f.ctx).Then(clientv3.OpGet(readyKey), clientv3.OpGet(receiptKey)).Commit()
	if err != nil {
		t.Fatal(err)
	}
	rows, err := transactionReads(view.Responses, 2)
	if err != nil || !f.store.completedProtectionConsumer(hold, consumer, rows[0], rows[1], false) {
		t.Fatalf("signed terminal result blocked a new hold of the same release: %v", err)
	}
	otherRelease := hold
	otherRelease.Assignment.Release.WorkID = "work-" + strings.Repeat("b", 64)
	otherHoldFence := hold
	otherHoldFence.Assignment.Fence++
	otherConsumerFence := consumer
	otherConsumerFence.Assignment.Fence++
	if f.store.completedProtectionConsumer(otherRelease, consumer, rows[0], rows[1], false) ||
		f.store.completedProtectionConsumer(otherHoldFence, consumer, rows[0], rows[1], false) ||
		f.store.completedProtectionConsumer(hold, otherConsumerFence, rows[0], rows[1], false) ||
		f.store.completedProtectionConsumer(hold, consumer, nil, rows[1], false) {
		t.Fatal("renewal accepted another Work, assignment fence or incomplete consumer")
	}
	newHold := hold
	newHold.AttemptFence++
	newHold.OperationID = scheduledRouteStageID(assignment, hold.Target, newHold.AttemptFence)
	now := time.Now().UTC()
	newHold.IssuedAt, newHold.ExpiresAt = now.Format(time.RFC3339Nano), now.Add(time.Minute).Format(time.RFC3339Nano)
	newProof := encode(sign(newHold))
	updated, err := f.primary.Put(f.ctx, routeStageReadyKey(f.root, newHold.Target, assignment.Fence), newProof)
	if err != nil {
		t.Fatal(err)
	}
	current := domain.RouteStagePin{Identity: newHold.Target, AssignmentFence: assignment.Fence,
		AttemptFence: newHold.AttemptFence, ReadyRevision: updated.Header.Revision, ReceiptDigest: digestBytes([]byte(newProof))}
	var checks routedDependencyChecks
	if err := f.store.pinEarlierPFHold(f.ctx, current, oldPin, &checks); err != nil {
		t.Fatalf("new protection invalidated the downstream signature: %v", err)
	}
	if result, err := f.primary.Txn(f.ctx).If(checks.conditions...).Then(clientv3.OpGet(receiptKey)).Commit(); err != nil || !result.Succeeded {
		t.Fatalf("history checks were not pinned: %v", err)
	}
	invalid := oldPin
	invalid.ReceiptDigest = digest
	if err := f.store.pinEarlierPFHold(f.ctx, current, invalid, &routedDependencyChecks{}); !errors.Is(err, ErrRoutedDependency) {
		t.Fatalf("changed historical digest accepted: %v", err)
	}
}

func TestPFRetirementKeepingLocalHasBoundedNativeProtection(t *testing.T) {
	local := domain.OPNsensePolicyProgram{Model: domain.OPNsensePolicyModel{
		Sources: []domain.OPNsensePolicySource{{SubjectID: "local"}},
	}}
	previous := domain.OPNsensePolicyProgram{Model: domain.OPNsensePolicyModel{
		Sources: []domain.OPNsensePolicySource{{SubjectID: "local"}, {SubjectID: "mesh"}},
	}}
	artifact := compiler.StagedRouteNodeArtifact{
		Inputs: domain.SnapshotManifest{CompilerVersion: compiler.MixedRouteReleaseCompilerV3},
		OPNsense: &compiler.OPNsenseStagedPlan{
			Native: compiler.OPNsenseNativePlan{Policy: &domain.OPNsensePolicyPreparation{
				Program: local, WithdrawFrom: &previous,
				StagedLocal: &domain.OPNsenseStagedLocalBaseline{Program: &local},
			}},
		},
	}
	if !supportsRearmingPFProtection(artifact) {
		t.Fatal("withdrawal retaining local rules must publish its native protection cutoff to downstream activation")
	}
	if canRearmPFProtection(artifact, domain.RouteStageAssignment{}) {
		t.Fatal("withdrawal cannot renew without a confirmed predecessor")
	}
	confirmed := domain.RouteStageAssignment{PredecessorDigest: strings.Repeat("a", 64)}
	if !canRearmPFProtection(artifact, confirmed) {
		t.Fatal("withdrawal with a confirmed predecessor must use the existing guarded renewal")
	}
}

func TestInitialPFRearmRequiresPreparedOrdinaryPublication(t *testing.T) {
	prepared := compiler.OPNsenseStagedPlan{
		Native:        compiler.OPNsenseNativePlan{Policy: &domain.OPNsensePolicyPreparation{}},
		PreparedPaths: []domain.InventoryOPNsensePreparedPath{{}},
	}
	artifact := compiler.StagedRouteNodeArtifact{
		Inputs: domain.SnapshotManifest{CompilerVersion: compiler.MixedRouteReleaseCompilerV3}, OPNsense: &prepared,
	}
	initial := domain.RouteStageAssignment{}
	if !canRearmPFProtection(artifact, initial) {
		t.Fatal("ordinary prepared first release cannot renew")
	}
	prepared.Native.Policy.WithdrawFrom = &domain.OPNsensePolicyProgram{}
	if canRearmPFProtection(artifact, initial) {
		t.Fatal("withdrawal without an installed predecessor can renew")
	}
	prepared.Native.Policy.WithdrawFrom = nil
	prepared.Native.Policy.Removal = &domain.OPNsensePolicyRemoval{}
	if canRearmPFProtection(artifact, initial) {
		t.Fatal("unbind without an installed predecessor can renew")
	}
	prepared.Native.Policy.Removal = nil
	prepared.PreparedPaths = nil
	if canRearmPFProtection(artifact, initial) {
		t.Fatal("first release without native path preparation can renew")
	}
	artifact.OPNsense = nil
	if canRearmPFProtection(artifact, initial) {
		t.Fatal("another platform got PF protection renewal")
	}
}
