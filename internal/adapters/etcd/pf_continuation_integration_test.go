//go:build linux

package etcd

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

func TestDevicePolicyPFContinuationAtomicWorkAndReplay(t *testing.T) {
	t.Run("failed activation preserves original watermark", func(t *testing.T) { testDevicePolicyPFContinuation(t, domain.OPNsenseActivationDeadline) })
	t.Run("restart recovers claimed PF activation", func(t *testing.T) { testDevicePolicyPFContinuation(t, domain.OPNsenseActivationInterrupted) })
	t.Run("signed activations support v2 and unbind", func(t *testing.T) { testDevicePolicyPFContinuation(t, "") })
}

func testDevicePolicyPFContinuation(t *testing.T, failureCode string) {
	t.Helper()
	mesh := loadPFContinuationMeshFixture(t)
	f := newInventoryAuthorityFixtureWithSigners(t, mesh.pf.NodeID, 90*time.Second, mesh.peerSigner)
	f.source.Kind = domain.InventoryOPNsenseConfigd
	scope := f.scope.NodeRecoveryScope
	subject, address := reverseDevicePolicySource(t, f, true)
	const actor, localPolicy = "operator", "local-policy"
	target := domain.EnrolledPolicyTargetResourceID(scope)
	auth, fence := deviceWorkspaceGrants(t, f, actor, []string{target, mesh.Inputs.ResourceID, localPolicy, domain.RoleBindingResourceID(subject)})
	request := controller.AtomicCommit{TenantID: scope.TenantID, ActorID: actor, ResourceID: target, AuthorizationFence: fence}

	// Seal the local template while neutral, then model the earlier public
	// mesh activation using real staged permit and receipt transactions.
	registration, err := f.store.StartDevicePolicyTargetRegistration(f.ctx, request, scope, "verify-pf-continuation-target", auth)
	if err != nil {
		t.Fatal(err)
	}
	ticket, err := f.store.PollDevicePolicyTargetRegistration(f.ctx, scope, target)
	if err != nil || ticket == nil || ticket.ID != registration.ID {
		t.Fatalf("target challenge: %+v %v", ticket, err)
	}
	neutral := enrolledNeutralPFFixture(t, *ticket, address.String())
	model := neutral.Program.Model
	model.Scope, model.Lease = mesh.plan.Program.Model.Scope, mesh.plan.Program.Model.Lease
	neutral.Program, err = compiler.CompileOPNsenseDevicePolicyTargetProbe(*ticket, model)
	if err != nil {
		t.Fatal(err)
	}
	neutral.NativeCandidateDigest = digestBytes(compiler.RenderOPNsensePolicy(neutral.Program))
	neutral.OriginalRows[0] = strings.Replace(neutral.OriginalRows[0], "switchyard:device-policy:lease", "switchyard:clients:lease", 1)
	var group bytes.Buffer
	encoder := json.NewEncoder(&group)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(neutral.OriginalRows); err != nil {
		t.Fatal(err)
	}
	neutral.GroupBeforeDigest = digestBytes(bytes.TrimSuffix(group.Bytes(), []byte("\n")))
	verified, err := domain.SignDevicePolicyTargetResult(domain.DevicePolicyTargetResult{
		Challenge: *ticket, ObservedAt: time.Now().UTC(), OPNsense: neutral,
	}, f.signing)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.ReportDevicePolicyTargetRegistration(f.ctx, scope, verified); err != nil {
		t.Fatal(err)
	}
	registered, err := f.store.GetDevicePolicyTargetRegistration(f.ctx, request, scope, registration.ID, auth)
	if err != nil || registered.State != "registered" {
		t.Fatalf("target was not sealed: %+v %v", registered, err)
	}
	mesh.publishAndActivate(t, f)

	localIntent := []byte(`{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"block"},"addressGroups":[],"rules":[]}`)
	policyRequest := request
	policyRequest.ResourceID, policyRequest.Content = localPolicy, localIntent
	policyRequest.RequestID, policyRequest.IdempotencyKey = "publish-local-package", "publish-local-package"
	policyRequest.Precondition = controller.CreateIfAbsent
	policyRequest.Digest = policyRequest.RequestDigest()
	if _, err := f.store.CommitIntent(f.ctx, policyRequest); err != nil {
		t.Fatalf("publish local package: %v", err)
	}
	binding := domain.RoleBindingIntent{SchemaVersion: domain.RoleBindingIntentVersion, Subject: subject, Managed: true,
		Policy: &domain.RoleBindingPolicy{TenantID: scope.TenantID, ResourceID: localPolicy, Revision: 1, Digest: digestBytes(localIntent)},
		Management: &domain.RoleBindingManagement{Interface: domain.InventoryInterfaceReference{Scope: f.scope, Source: f.source, InterfaceID: "stable-local-id"},
			ConfirmationRevision: 1, Visibility: domain.SubjectIndividual, InternetDestinations: model.Scope.InternetDestinations,
			InternalDestinations: model.Scope.InternalDestinations, ManagementDestinations: model.Scope.ManagementDestinations}}
	change := domain.DevicePolicyDeploymentChange{Scope: scope, Binding: binding}
	replica, err := NewFencedCommitStore(f.ctx, f.primary, f.root, f.store.writer, Timeouts{})
	if err != nil {
		t.Fatal(err)
	}
	stores := []*Store{f.store, replica}
	var preparations [2]DevicePolicyPreparationView
	var errs [2]error
	runPFContinuationRace(func(i int) {
		preparations[i], errs[i] = stores[i].StartDevicePolicyPreparation(f.ctx, request, "prepare-pf-continuation", change, auth)
	})
	var id string
	for i, view := range preparations {
		if errs[i] == nil {
			if id != "" && id != view.JobID {
				t.Fatal("two preparation jobs won the same source")
			}
			id = view.JobID
		} else if !errors.Is(errs[i], controller.ErrRevisionConflict) && !errors.Is(errs[i], ErrPreparationBusy) {
			t.Fatalf("prepare replica %d: %v", i, errs[i])
		}
	}
	if id == "" {
		t.Fatal("no preparation survived")
	}
	job, err := f.store.PollPolicyPreparation(f.ctx, scope, target)
	if err != nil || job == nil || job.JobID != id {
		t.Fatalf("poll continuation preparation: %+v %v", job != nil, err)
	}
	reportPFContinuationPreparationFixture(t, f, *job)
	request.Content, request.Precondition = job.Candidate, controller.CreateIfAbsent
	request.PlanHash, err = f.store.PreviewCompilation(f.ctx, request)
	if err != nil {
		t.Fatalf("preview local Work: %v", err)
	}
	marker := routeStageConfirmedKey(f.root, scope)
	before, err := f.primary.Get(f.ctx, marker)
	if err != nil || len(before.Kvs) != 1 {
		t.Fatalf("original activation watermark: %v", err)
	}
	peerPrefix := routeStageScopeKey(f.root, mesh.peerSigner.Scope)
	peerBefore, err := f.primary.Get(f.ctx, peerPrefix, clientv3.WithPrefix())
	if err != nil {
		t.Fatal(err)
	}
	var attempts [2]controller.AtomicCommit
	var results [2]controller.CommitResult
	runPFContinuationRace(func(i int) {
		attempts[i] = request
		suffix := []string{"a", "b"}[i]
		attempts[i].RequestID, attempts[i].IdempotencyKey = "submit-"+suffix, "submit-"+suffix
		attempts[i].Digest = attempts[i].RequestDigest()
		results[i], errs[i] = stores[i].CommitIntent(f.ctx, attempts[i])
	})
	winner := -1
	for i, result := range results {
		if errs[i] == nil && result.Revision == 1 {
			if winner >= 0 {
				t.Fatal("two local works won the same revision")
			}
			winner = i
		}
	}
	if winner < 0 {
		t.Fatalf("no local Work was committed: %v", errs)
	}
	work := results[winner]
	localKeys := keysFor(f.root, request, work.Revision, work.WorkID)
	intent := pfContinuationIntentHistory(f.root, scope, work.WorkID)
	committed, err := f.primary.Txn(f.ctx).Then(clientv3.OpGet(localKeys.work), clientv3.OpGet(intent),
		clientv3.OpGet(localKeys.current), clientv3.OpGet(devicePolicyWorkspaceKey(f.root, scope))).Commit()
	if err != nil {
		t.Fatal(err)
	}
	stored, err := transactionReads(committed.Responses, 4)
	if err != nil || !immutableKV(stored[1]) || stored[0].ModRevision != stored[1].ModRevision ||
		stored[1].ModRevision != stored[2].ModRevision || stored[2].ModRevision != stored[3].ModRevision {
		t.Fatalf("Work, intent and workspace were not written by one CAS: %v", err)
	}
	replay, err := stores[1-winner].CommitIntent(f.ctx, attempts[winner])
	if err != nil || replay.WorkID != work.WorkID || replay.Revision != work.Revision {
		t.Fatalf("same Work did not replay after a lost ACK: %+v %v", replay, err)
	}

	if failureCode == "" {
		if _, err := f.store.ReconcileRoutedResource(f.ctx, RoutedResourceScope{TenantID: scope.TenantID, ResourceID: mesh.Inputs.ResourceID}); err != nil {
			t.Fatalf("install scoped assignment before refreshing the peer: %v", err)
		}
		refreshRetainedOpenWrtReturn(t, f, mesh)
		checkPFContinuationProtectAfterPeerRefresh(t, f, mesh)
		assertPFContinuationConfirmed(t, f, request, mesh, work)
		prior, err := f.store.CurrentRouteStage(f.ctx, scope, domain.ActivateIngress)
		if err != nil || !prior.Recorded {
			t.Fatalf("confirmed staged local proof is unavailable: %v", err)
		}
		if _, err := f.store.readPFContinuationBasis(f.ctx, scope); err != nil {
			proof, pins, peerErr := f.store.readRetainedStageActivation(f.ctx, prior.Permit.Assignment.Release, prior.Permit.Target)
			t.Fatalf("v1 was shown confirmed but cannot feed a continuation: %v (signed=%t pins=%d readErr=%v)", err,
				proof.Receipt.Signature != "", len(pins.conditions), peerErr)
		}
		policyRequest.ExpectedRevision, policyRequest.Precondition = 1, controller.UpdateRevision
		policyRequest.RequestID, policyRequest.IdempotencyKey = "publish-local-package-v2", "publish-local-package-v2"
		policyRequest.Digest = policyRequest.RequestDigest()
		if _, err := f.store.CommitIntent(f.ctx, policyRequest); err != nil {
			t.Fatalf("publish local package v2: %v", err)
		}
		v2 := request
		v2.ExpectedRevision, v2.Precondition = 1, controller.UpdateRevision
		change.Binding.Policy.Revision = 2
		change.ExpectedRoleRevision, change.ExpectedNodeRevision = 1, 1
		workV2 := publishPFContinuationFixture(t, f, v2, change, auth, "local-v2")
		assertPFContinuationConfirmed(t, f, v2, mesh, workV2)
		observed, err := f.store.readPFContinuationBasis(f.ctx, scope)
		if err != nil || observed.preflight.Predecessor.Receipt.Permit.Assignment.PFContinuation.LocalRelease.WorkID != workV2.WorkID {
			t.Fatalf("staged-local v2 proof is not authoritative: %v", err)
		}
		artifact, _, err := compiler.VerifyAssignedStagedRouteOperation(observed.assignment.Projection,
			observed.assignment.Assignment, domain.ActivateIngress)
		if err != nil {
			t.Fatal(err)
		}
		staged := compiler.OPNsenseMeshStagedLocal(*artifact.OPNsense.Native.Policy, observed.preflight.Predecessor)
		if guards, err := f.store.pinStagedLocalPublication(f.ctx, scope, staged); err != nil || len(guards) == 0 {
			t.Fatalf("mesh retirement could not pin the retained local revision: %v", err)
		}
		bad := *staged
		bad.Program = nil
		if _, err := f.store.pinStagedLocalPublication(f.ctx, scope, &bad); !errors.Is(err, domain.ErrPFRetainedMeshChanged) {
			t.Fatalf("mesh retirement accepted substituted local rules: %v", err)
		}
		v2.ExpectedRevision = 2
		change.ExpectedRoleRevision, change.ExpectedNodeRevision = 2, 2
		change.Binding = domain.RoleBindingIntent{SchemaVersion: domain.RoleBindingIntentVersion, Subject: subject}
		unbound := publishPFContinuationFixture(t, f, v2, change, auth, "local-unbind")
		assertPFContinuationConfirmed(t, f, v2, mesh, unbound)
		watermark, err := f.primary.Get(f.ctx, marker)
		if err != nil || len(watermark.Kvs) != 1 {
			t.Fatalf("final signed activation missing: %v", err)
		}
		installed, signed := readSignedRouteStage(watermark.Kvs[0], f.store.writer.head)
		a := installed.Receipt.Permit.Assignment
		if !signed || a.Release != prior.Permit.Assignment.Release || a.PFContinuation.LocalRelease.WorkID != unbound.WorkID ||
			a.PFContinuation.InputGeneration != prior.Permit.Assignment.PFContinuation.InputGeneration+2 {
			t.Fatalf("unbind changed public lineage or lost the local revision: %+v", a)
		}
		intent, err := f.store.readPFContinuationIntent(f.ctx, scope)
		var final compiler.PFContinuationProjection
		if err != nil || json.Unmarshal(intent.intent.Assignment.Projection, &final) != nil || final.LocalProgram != nil {
			t.Fatalf("unbind left native rules for the local policy: %v", err)
		}
		assertPFContinuationPeerUnchanged(t, f, peerPrefix, peerBefore, true)
		verifyRetainedOpenWrtCanReport(t, f, mesh)
		return
	}
	var undelivered domain.SignedRouteStageReceipt
	for round := 0; round < 6 && undelivered.Signature == ""; round++ {
		if _, err := f.store.ReconcileRoutedResource(f.ctx, RoutedResourceScope{TenantID: scope.TenantID, ResourceID: mesh.Inputs.ResourceID}); err != nil {
			t.Fatalf("reconcile scoped assignment: %v", err)
		}
		advancePFContinuationNativeFixture(t, f, scope, f.signing, func(proof domain.SignedRouteStageReceipt) { undelivered = proof })
		if undelivered.Signature == "" {
			refreshOpenWrtAfterLocalPreparation(t, f, mesh)
		}
	}
	if undelivered.Signature == "" {
		t.Fatal("the candidate never reached scoped activation")
	}
	assertFailedPFPredecessorRefresh(t, f, mesh, request, change, auth, before.Kvs[0].Value, undelivered, work.WorkID, fence, failureCode)
	after, err := f.primary.Get(f.ctx, marker)
	if err != nil || len(after.Kvs) != 1 || after.Kvs[0].ModRevision <= before.Kvs[0].ModRevision {
		t.Fatalf("the later successful publication did not advance confirmation: %v", err)
	}
	assertPFContinuationPeerUnchanged(t, f, peerPrefix, peerBefore, true)

}

// Hold back the signed failure through the native cutoff, then replay it.
// The previous signed activation must remain the watermark until a later
// publication has actually installed.
func assertFailedPFPredecessorRefresh(t *testing.T, f inventoryAuthorityFixture, mesh pfContinuationMeshFixture,
	request controller.AtomicCommit, change domain.DevicePolicyDeploymentChange, auth DevicePolicyAuthorizer, priorRaw []byte, undelivered domain.SignedRouteStageReceipt, failedWorkID string, fence domain.AuthFencePreconditions,
	failureCode string,
) {
	t.Helper()
	scope := change.Scope
	var prior domain.SignedRouteStageReceipt
	if err := json.Unmarshal(priorRaw, &prior); err != nil {
		t.Fatal(err)
	}
	hold, err := f.store.CurrentRouteStage(f.ctx, scope, domain.ProtectIngress)
	if err != nil || !hold.Recorded {
		t.Fatalf("failed hold record unavailable: %v", err)
	}
	deadline, err := time.Parse(time.RFC3339Nano, hold.Permit.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.ClaimRouteStageObservation(f.ctx, prior); err == nil {
		t.Fatal("previous native activation could refresh while the failed hold remained valid")
	}
	restart := failureCode == domain.OPNsenseActivationInterrupted
	if restart {
		if _, err := f.store.PrepareRouteStageReceiptRecovery(f.ctx, prior); err == nil {
			t.Fatal("a still-held activation was disclosed for failure recovery")
		}
	}
	time.Sleep(max(0, time.Until(deadline)+25*time.Millisecond))
	p := prior.Receipt.Permit
	if _, err := f.store.pinPFContinuationRollback(f.ctx, scope); !errors.Is(err, domain.ErrPFContinuationInactive) {
		t.Fatalf("missing failure reopened rollback: %v", err)
	}
	failed := undelivered.Receipt.Permit
	claimed, err := f.store.pinPFActivationClaim(f.ctx, failed)
	if err != nil || !claimed.recorded {
		t.Fatalf("the activated native attempt did not retain its exact claim: %v", err)
	}
	if _, err := f.store.ReconcileRoutedResource(f.ctx, RoutedResourceScope{TenantID: scope.TenantID, ResourceID: mesh.Inputs.ResourceID}); err != nil {
		t.Fatalf("reconcile with its failure still in flight: %v", err)
	}
	if restart {
		undelivered = recoverInterruptedPFActivationFixture(t, f, prior, failed)
	}
	failureKey := routeStageFailureKey(f.root, failed.Target, failed.Assignment.Fence)
	watermarkKey := routeStageConfirmedKey(f.root, scope)
	for range 2 {
		if err := f.store.RecordRouteStageReceipt(f.ctx, undelivered); err != nil {
			t.Fatalf("replay after native cutoff: %v", err)
		}
	}
	view, err := f.primary.Txn(f.ctx).Then(clientv3.OpGet(failureKey), clientv3.OpGet(watermarkKey)).Commit()
	if err != nil {
		t.Fatal(err)
	}
	rows, err := transactionReads(view.Responses, 2)
	if err != nil || rows[0] == nil || rows[0].Version != 1 || rows[1] == nil ||
		!bytes.Equal(rows[1].Value, priorRaw) {
		t.Fatalf("duplicate replay rewrote the failure or active watermark: %v", err)
	}
	readback, found, err := f.store.LookupWork(f.ctx, controller.AtomicWorkRead{TenantID: scope.TenantID, ResourceID: request.ResourceID,
		WorkID: failedWorkID, AuthorizationFence: fence})
	if err != nil || !found || readback.Installation == nil {
		t.Fatalf("local Work is not readable: %+v %v", readback.Installation, err)
	}
	if !slices.ContainsFunc(readback.Installation.Stages, func(stage domain.RoutedStageStatus) bool {
		return stage.Stage == domain.ActivateIngress && stage.FailureCode == failureCode
	}) {
		t.Fatalf("failure reason was not projected to the local Work: %+v", readback.Installation)
	}
	if _, err := f.store.pinPFContinuationRollback(f.ctx, scope); err != nil {
		t.Fatalf("replay did not unlock restored checkpoint verification: %v", err)
	}
	if _, _, err := f.store.pinDevicePolicyContinuation(f.ctx, request, scope, change.Binding.Subject); !errors.Is(err, domain.ErrPFContinuationInactive) {
		t.Fatalf("old sample reopened publication without a new native observation: %v", err)
	}
	if _, err := f.store.ClaimRouteStageObservation(f.ctx, prior); err != nil {
		_, basisErr := f.store.readPFContinuationBasis(f.ctx, scope)
		t.Fatalf("after the signed hold expires a restored checkpoint cannot read back: claim=%v, basis=%v", err, basisErr)
	}
	discovered, err := f.store.CurrentRouteStage(f.ctx, scope, domain.ActivateIngress)
	if err != nil || !discovered.Recorded || !discovered.Permit.Equal(p) {
		t.Fatalf("node could not discover the read-only predecessor: %v", err)
	}
	if _, err := f.store.ClaimRouteStage(f.ctx, p); err == nil {
		t.Fatal("archived activation regained write authority")
	}
	digest, err := prior.Digest()
	if err != nil {
		t.Fatal(err)
	}
	report := domain.RouteStageObservation{SchemaVersion: domain.RouteStageObservationVersion, Target: p.Target,
		OperationID: p.OperationID, ReceiptDigest: digest, ObservationDigest: prior.Receipt.ObservationDigest,
		ObservedAt: deadline.Add(-time.Millisecond).UTC().Format(time.RFC3339Nano)}
	stale, err := domain.SignRouteStageObservation(report, f.signing)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.RecordRouteStageObservation(f.ctx, stale); !errors.Is(err, domain.ErrRouteStageObservation) {
		t.Fatalf("observation from before rollback cutoff was accepted: %v", err)
	}
	report.ObservedAt = time.Now().UTC().Format(time.RFC3339Nano)
	observed, err := domain.SignRouteStageObservation(report, f.signing)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.RecordRouteStageObservation(f.ctx, observed); err != nil {
		t.Fatalf("record the fresh native readback after rollback: %v", err)
	}
	// The real OpenWrt node renews these samples while PF recovers.
	for _, stage := range []domain.NativeStage{domain.PrepareEgress, domain.PrepareReturn, domain.ProtectIngress} {
		current, err := f.store.CurrentRouteStage(f.ctx, mesh.peerSigner.Scope, stage)
		if err != nil || !current.Recorded {
			t.Fatalf("no recorded OpenWrt %s: %v", stage, err)
		}
		p := current.Permit
		ready, err := f.primary.Get(f.ctx, routeStageReadyKey(f.root, p.Target, p.Assignment.Fence))
		if err != nil || len(ready.Kvs) != 1 {
			t.Fatalf("missing signed OpenWrt %s: %v", stage, err)
		}
		proof, valid := readSignedRouteStage(ready.Kvs[0], f.store.writer.head)
		if !valid {
			t.Fatalf("invalid signed OpenWrt %s", stage)
		}
		digest, err := proof.Digest()
		if err != nil {
			t.Fatal(err)
		}
		sample, err := domain.SignRouteStageObservation(domain.RouteStageObservation{
			SchemaVersion: domain.RouteStageObservationVersion, Target: p.Target, OperationID: p.OperationID,
			ReceiptDigest: digest, ObservationDigest: proof.Receipt.ObservationDigest,
			ObservedAt: time.Now().UTC().Format(time.RFC3339Nano),
		}, mesh.peerKey)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.store.RecordRouteStageObservation(f.ctx, sample); err != nil {
			t.Fatalf("refresh OpenWrt %s after PF rollback: %v", stage, err)
		}
	}
	verifyRetainedOpenWrtCanReport(t, f, mesh)
	basis, _, err := f.store.pinDevicePolicyContinuation(f.ctx, request, scope, change.Binding.Subject)
	if err != nil || basis == nil || basis.preflight.Predecessor.Receipt.Permit.OperationID != p.OperationID ||
		basis.assignment.Assignment.Fence != hold.Permit.Assignment.Fence {
		t.Fatalf("the restored proof did not reopen publication with the failed fence retained: %v", err)
	}
	request.ExpectedRevision, request.Precondition = 1, controller.UpdateRevision
	change.ExpectedRoleRevision, change.ExpectedNodeRevision = 1, 1
	change.Binding = domain.RoleBindingIntent{SchemaVersion: domain.RoleBindingIntentVersion, Subject: change.Binding.Subject}
	work := publishPFContinuationFixture(t, f, request, change, auth, "local-after-rollback")
	assertPFContinuationConfirmed(t, f, request, mesh, work)
	current, err := f.store.CurrentRouteStage(f.ctx, scope, domain.ActivateIngress)
	if err != nil || !current.Recorded || current.Permit.Assignment.Fence != hold.Permit.Assignment.Fence+1 ||
		current.Permit.Assignment.PredecessorDigest != digest || current.Permit.Assignment.Release != p.Assignment.Release {
		t.Fatalf("new activation did not advance the fence from the exact restored checkpoint: %+v %v", current, err)
	}
	if err := f.store.RecordRouteStageReceipt(f.ctx, undelivered); !errors.Is(err, domain.ErrPFActivationFailureSuperseded) {
		t.Fatalf("replaced assignment did not produce a terminal replay result: %v", err)
	}
}

func recoverInterruptedPFActivationFixture(t *testing.T, f inventoryAuthorityFixture, prior domain.SignedRouteStageReceipt,
	claimed domain.RouteStagePermit,
) domain.SignedRouteStageReceipt {
	t.Helper()
	wrong := prior.Receipt
	wrong.ObservationDigest = strings.Repeat("e", 64)
	other, err := domain.SignRouteStageReceipt(wrong, f.signing)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.PrepareRouteStageReceiptRecovery(f.ctx, other); err == nil {
		t.Fatal("a different signed checkpoint recovered the interrupted claim")
	}
	permit, err := f.store.PrepareRouteStageReceiptRecovery(f.ctx, prior)
	if err != nil || !permit.Equal(claimed) || permit.ValidAt(time.Now()) {
		t.Fatalf("recovery must disclose only the exact expired claim: %v", err)
	}
	if _, err := f.store.ClaimRouteStage(f.ctx, permit); err == nil {
		t.Fatal("the expired claim regained execution authority")
	}
	failure, err := domain.SignRouteStageReceipt(domain.RouteStageReceipt{
		SchemaVersion: domain.RouteStageReceiptVersion, Permit: permit, ObservedAt: time.Now().UTC().Format(time.RFC3339Nano),
		FailureCode:    domain.OPNsenseActivationInterrupted,
		FailureSummary: domain.OPNsenseActivationFailureSummary(domain.OPNsenseActivationInterrupted),
	}, f.signing)
	if err != nil {
		t.Fatal(err)
	}
	return failure
}

func checkPFContinuationProtectAfterPeerRefresh(t *testing.T, f inventoryAuthorityFixture, mesh pfContinuationMeshFixture) {
	t.Helper()
	scope := f.scope.NodeRecoveryScope
	resource := RoutedResourceScope{TenantID: scope.TenantID, ResourceID: mesh.Inputs.ResourceID}
	advancePFContinuationNativeFixture(t, f, scope, f.signing, nil)
	if _, err := f.store.ReconcileRoutedResource(f.ctx, resource); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.CurrentRouteStage(f.ctx, scope, domain.ProtectIngress); !errors.Is(err, domain.ErrRouteStageNotIssued) {
		t.Fatalf("old OpenWrt sample should not start protection: %v", err)
	}
	if !refreshOpenWrtAfterLocalPreparation(t, f, mesh) {
		t.Fatal("missing local native preparations before refreshing the peer")
	}
	if _, err := f.store.ReconcileRoutedResource(f.ctx, resource); err != nil {
		t.Fatal(err)
	}
	protect, err := f.store.CurrentRouteStage(f.ctx, scope, domain.ProtectIngress)
	if err != nil || protect.Recorded {
		t.Fatalf("a new peer sample should issue the PF protection permit immediately: %v", err)
	}
	start, _ := time.Parse(time.RFC3339Nano, protect.Permit.IssuedAt)
	end, _ := time.Parse(time.RFC3339Nano, protect.Permit.ExpiresAt)
	if end.Sub(start) != 30*time.Second {
		t.Fatalf("protection permit duration %s, want 30s", end.Sub(start))
	}
}

func refreshOpenWrtAfterLocalPreparation(t *testing.T, f inventoryAuthorityFixture, mesh pfContinuationMeshFixture) bool {
	t.Helper()
	for _, stage := range []domain.NativeStage{domain.PrepareEgress, domain.PrepareReturn} {
		local, err := f.store.CurrentRouteStage(f.ctx, f.scope.NodeRecoveryScope, stage)
		if err != nil && !errors.Is(err, domain.ErrRouteStageNotIssued) {
			t.Fatal(err)
		}
		if !local.Recorded || local.Permit.Assignment.PFContinuation == (domain.PFRouteContinuation{}) {
			return false
		}
	}
	verifyRetainedOpenWrtCanReport(t, f, mesh)
	return true
}

func refreshRetainedOpenWrtReturn(t *testing.T, f inventoryAuthorityFixture, mesh pfContinuationMeshFixture) {
	t.Helper()
	peer := mesh.peerSigner.Scope
	current, err := f.store.CurrentRouteStage(f.ctx, peer, domain.PrepareReturn)
	if err != nil || !current.Recorded {
		t.Fatalf("original OpenWrt return must be signed: %v", err)
	}
	p := current.Permit
	pf, err := f.store.readPFContinuationIntent(f.ctx, mesh.pf)
	if err != nil || pf.intent.Assignment.Assignment.Fence != 2 || p.Assignment.Fence != 1 {
		t.Fatalf("expected PF fence 2 and OpenWrt fence 1: %v", err)
	}
	assigned, err := f.primary.Get(f.ctx, routeStageAssignmentKey(f.root, mesh.pf))
	if err != nil || len(assigned.Kvs) != 1 {
		t.Fatalf("PF assignment missing: %v", err)
	}
	record, err := f.store.readStagedRouteAssignment(assigned.Kvs[0], mesh.pf)
	if err != nil || record.Assignment.Fence != 2 {
		t.Fatalf("PF continuation lacks an installed assignment: %v", err)
	}
	ready, err := f.primary.Get(f.ctx, routeStageReadyKey(f.root, p.Target, p.Assignment.Fence))
	if err != nil || len(ready.Kvs) != 1 {
		t.Fatalf("peer return ready missing: %v", err)
	}
	proof, valid := readSignedRouteStage(ready.Kvs[0], f.store.writer.head)
	if !valid {
		t.Fatal("OpenWrt return ready has an invalid signature")
	}
	issued, err := f.store.readRouteStageOperation(f.ctx, p.Target, p.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	at, _ := time.Parse(time.RFC3339Nano, proof.Receipt.ObservedAt)
	if _, _, err := f.store.pinRouteStageExecution(f.ctx, issued, at); err == nil {
		t.Fatal("current PF dependencies should reject the old OpenWrt return permit")
	}
	wrongReady := *ready.Kvs[0]
	wrongReady.ModRevision++
	if _, _, err := f.store.pinPFContinuationPeerObservation(f.ctx, issued, &wrongReady, at); err == nil {
		t.Fatal("accepted a return ready revision that the OpenWrt activation never referenced")
	}
	wrongRelease := issued
	wrongRelease.Permit.Assignment.Release.Revision++
	if _, _, err := f.store.pinPFContinuationPeerObservation(f.ctx, wrongRelease, ready.Kvs[0], at); err == nil {
		t.Fatal("accepted a return permit from a different release")
	}
	if _, _, err := f.store.pinPFContinuationPeerObservation(f.ctx, issued, nil, at); err == nil {
		t.Fatal("accepted a new return preparation without its durable receipt")
	}
	for _, stage := range []domain.NativeStage{domain.PrepareEgress, domain.PrepareReturn, domain.ProtectIngress, domain.ActivateIngress} {
		held, err := f.store.CurrentRouteStage(f.ctx, peer, stage)
		if err != nil || !held.Recorded {
			t.Fatalf("read held peer stage %s: %v", stage, err)
		}
		claim := held.Permit
		if stage != domain.PrepareReturn && stage != domain.ActivateIngress {
			// These stages can still run their regular checks on the original
			// assignment. The archived proof cannot authorize a new claim.
			claim.OperationID = "unexpected-peer-claim"
		}
		if _, err := f.store.ClaimRouteStage(f.ctx, claim); err == nil {
			t.Fatalf("archived proof authorized an installation claim for %s", stage)
		}
		if _, err := f.store.IssueRouteStage(f.ctx, p.Assignment, stage, "unexpected-new-peer-stage", time.Second); err == nil {
			t.Fatalf("archived proof authorized issue for %s", stage)
		}
		if stage == domain.PrepareEgress || stage == domain.ProtectIngress {
			other, err := f.store.readRouteStageOperation(f.ctx, held.Permit.Target, held.Permit.OperationID)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := f.store.pinPFContinuationPeerObservation(f.ctx, other, nil, at); err == nil {
				t.Fatalf("archived proof authorized observations for %s", stage)
			}
		}
	}
	newReturn := proof.Receipt
	newReturn.Permit.OperationID = "unexpected-new-peer-return-receipt"
	signed, err := domain.SignRouteStageReceipt(newReturn, mesh.peerKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.RecordRouteStageReceipt(f.ctx, signed); err == nil {
		t.Fatal("archived proof admitted a new OpenWrt preparation receipt")
	}
	digest, err := proof.Digest()
	if err != nil {
		t.Fatal(err)
	}
	observationKey := routeStageObservationKey(f.root, p.Target, p.Assignment.Fence)
	var previous int64
	for range 2 {
		if _, err := f.store.ClaimRouteStageObservation(f.ctx, proof); err != nil {
			t.Fatalf("retained return observation claim: %v", err)
		}
		observation, err := domain.SignRouteStageObservation(domain.RouteStageObservation{
			SchemaVersion: domain.RouteStageObservationVersion, Target: p.Target, OperationID: p.OperationID, ReceiptDigest: digest,
			ObservationDigest: proof.Receipt.ObservationDigest, ObservedAt: time.Now().UTC().Format(time.RFC3339Nano),
		}, mesh.peerKey)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.store.RecordRouteStageObservation(f.ctx, observation); err != nil {
			t.Fatalf("retained return observation report: %v", err)
		}
		stored, err := f.primary.Get(f.ctx, observationKey)
		if err != nil || len(stored.Kvs) != 1 || stored.Kvs[0].ModRevision <= previous {
			t.Fatalf("return observation did not advance its own revision: %v", err)
		}
		previous = stored.Kvs[0].ModRevision
	}
	verifyRetainedOpenWrtCanReport(t, f, mesh)
}

func verifyRetainedOpenWrtCanReport(t *testing.T, f inventoryAuthorityFixture, mesh pfContinuationMeshFixture) {
	t.Helper()
	peer := mesh.peerSigner.Scope
	response, err := f.primary.Get(f.ctx, routeStageConfirmedKey(f.root, peer))
	if err != nil || len(response.Kvs) != 1 {
		t.Fatalf("the original OpenWrt activation is unavailable: %v", err)
	}
	proof, valid := readSignedRouteStage(response.Kvs[0], f.store.writer.head)
	if !valid {
		t.Fatal("the original OpenWrt activation no longer verifies")
	}
	if _, err := f.store.ClaimRouteStageObservation(f.ctx, proof); err != nil {
		t.Fatalf("OpenWrt cannot claim observation of its existing program: %v", err)
	}
	digest, err := proof.Digest()
	if err != nil {
		t.Fatal(err)
	}
	p := proof.Receipt.Permit
	report, err := domain.SignRouteStageObservation(domain.RouteStageObservation{
		SchemaVersion: domain.RouteStageObservationVersion, Target: p.Target, OperationID: p.OperationID, ReceiptDigest: digest,
		ObservationDigest: proof.Receipt.ObservationDigest, ObservedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}, mesh.peerKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.RecordRouteStageObservation(f.ctx, report); err != nil {
		issued, _ := f.store.readRouteStageOperation(f.ctx, p.Target, p.OperationID)
		at, _ := time.Parse(time.RFC3339Nano, proof.Receipt.ObservedAt)
		_, _, fallbackErr := f.store.pinPFContinuationPeerObservation(f.ctx, issued, nil, at)
		for _, pin := range p.Prerequisites {
			if pin.Identity.Platform == "opnsense" {
				_, archiveErr := f.store.pinArchivedPFDependencyForPeer(f.ctx, p.Assignment.Release, pin)
				t.Logf("PF prerequisite %s: %v", pin.Identity.Stage, archiveErr)
			} else {
				t.Logf("non-PF prerequisite %s", pin.Identity.Stage)
			}
		}
		t.Fatalf("OpenWrt cannot refresh its original activation: %v (retained-proof error: %v)", err, fallbackErr)
	}
}

func reportPFContinuationPreparationFixture(t *testing.T, f inventoryAuthorityFixture, job domain.PolicyPreparationJob) {
	t.Helper()
	projection, err := compiler.DecodeDevicePolicyPreparation(job)
	if err != nil || projection.OPNsense == nil || projection.OPNsense.Continuation == nil {
		t.Fatalf("missing continuation preflight: %v", err)
	}
	resolved, err := compiler.ResolvePreparationIntent(job)
	if err != nil {
		t.Fatal(err)
	}
	local, err := compiler.PFContinuationLocalProgram(projection, resolved)
	if err != nil {
		t.Fatal(err)
	}
	prior, draft, err := compiler.PFContinuationDraft(job.Scope, *projection.OPNsense.Continuation, local)
	if err != nil {
		t.Fatal(err)
	}
	facts := prior
	facts.Program, facts.ContinuationProtection = draft.Program, draft.ContinuationProtection
	facts.GroupBeforeDigest, facts.CandidateGroupDigest = prior.CandidateGroupDigest, strings.Repeat("9", 64)
	facts.NativeCandidateDigest = digestBytes(compiler.RenderOPNsensePolicy(facts.Program))
	facts.TransitionGroupDigest = strings.Repeat("8", 64)
	proof, err := domain.SignPolicyPreparationResult(job, reverseDevicePolicyJSON(t, compiler.OPNsensePolicyCapabilities{
		SchemaVersion: compiler.OPNsensePolicyCapabilitiesSchema, Preparation: facts, EnrolledExecutionVerified: true,
	}), "", f.signing)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.ReportPolicyPreparation(f.ctx, proof); err != nil {
		t.Fatalf("report continuation preflight: %v", err)
	}
}

func assertPFContinuationPeerUnchanged(t *testing.T, f inventoryAuthorityFixture, prefix string, peerBefore *clientv3.GetResponse, allowObservations bool) {
	t.Helper()
	peerAfter, err := f.primary.Get(f.ctx, prefix, clientv3.WithPrefix())
	if err != nil {
		t.Fatal(err)
	}
	before := make(map[string]int64, len(peerBefore.Kvs))
	for _, row := range peerBefore.Kvs {
		before[string(row.Key)] = row.ModRevision
	}
	for _, row := range peerAfter.Kvs {
		key := string(row.Key)
		if (!allowObservations || !strings.HasPrefix(key, prefix+"/observations/")) && before[key] != row.ModRevision {
			t.Fatalf("OpenWrt changed a non-observation record: %s", key)
		}
		delete(before, key)
	}
	if len(before) != 0 {
		t.Fatal("OpenWrt deleted an existing stage record")
	}
}

func publishPFContinuationFixture(t *testing.T, f inventoryAuthorityFixture, request controller.AtomicCommit,
	change domain.DevicePolicyDeploymentChange, auth DevicePolicyAuthorizer, operation string,
) controller.CommitResult {
	t.Helper()
	prepared, err := f.store.StartDevicePolicyPreparation(f.ctx, request, operation, change, auth)
	if err != nil {
		diagnostic, _ := controller.CompilationRejectionDiagnostic(err)
		t.Fatalf("prepare %s: %v (%+v)", operation, err, diagnostic)
	}
	job, err := f.store.PollPolicyPreparation(f.ctx, change.Scope, request.ResourceID)
	if err != nil || job == nil || prepared.JobID != job.JobID {
		t.Fatalf("poll %s: %v", operation, err)
	}
	reportPFContinuationPreparationFixture(t, f, *job)
	request.Content = job.Candidate
	request.PlanHash, err = f.store.PreviewCompilation(f.ctx, request)
	if err != nil {
		t.Fatalf("preview %s: %v", operation, err)
	}
	request.RequestID, request.IdempotencyKey = operation, operation
	request.Digest = request.RequestDigest()
	result, err := f.store.CommitIntent(f.ctx, request)
	if err != nil {
		t.Fatalf("submit %s: %v", operation, err)
	}
	return result
}

func assertPFContinuationConfirmed(t *testing.T, f inventoryAuthorityFixture, request controller.AtomicCommit,
	mesh pfContinuationMeshFixture, work controller.CommitResult,
) {
	t.Helper()
	scope := f.scope.NodeRecoveryScope
	for round := 0; round < 8; round++ {
		progress, err := f.store.ReconcileRoutedResource(f.ctx, RoutedResourceScope{TenantID: scope.TenantID, ResourceID: mesh.Inputs.ResourceID})
		if err != nil {
			t.Fatal(err)
		}
		if progress.Unfinished == 0 {
			result, found, err := f.store.LookupWork(f.ctx, controller.AtomicWorkRead{TenantID: scope.TenantID, ResourceID: request.ResourceID,
				WorkID: work.WorkID, AuthorizationFence: request.AuthorizationFence})
			if err != nil || !found || result.Installation == nil || result.Installation.Phase != domain.RoutedInstallConfirmed {
				t.Fatalf("local Work did not show the signed activation: %+v %v", result.Installation, err)
			}
			return
		}
		advancePFContinuationNativeFixture(t, f, scope, f.signing, nil)
		refreshOpenWrtAfterLocalPreparation(t, f, mesh)
	}
	t.Fatal("PF continuation did not finish")
}

func runPFContinuationRace(action func(int)) {
	start := make(chan struct{})
	var done sync.WaitGroup
	for i := range 2 {
		done.Go(func() {
			<-start
			action(i)
		})
	}
	close(start)
	done.Wait()
}

type pfContinuationMeshFixture struct {
	Artifact json.RawMessage
	PlanHash string
	Inputs   domain.CompilationInputs
	Intent   domain.Snapshot

	pf         domain.NodeRecoveryScope
	plan       domain.OPNsensePolicyPreparation
	peerSigner domain.NodeRecoverySigner
	peerKey    ed25519.PrivateKey
}

func loadPFContinuationMeshFixture(t *testing.T) pfContinuationMeshFixture {
	t.Helper()
	// Compiled by the existing direct-appliance compiler fixture, with a
	// canonical enrolled PF identity and documentation-only networks.
	raw, err := os.ReadFile("testdata/pf-continuation-mesh.json")
	var fixture pfContinuationMeshFixture
	if err != nil || json.Unmarshal(raw, &fixture) != nil {
		t.Fatalf("read compiled fixture: %v", err)
	}
	steps, err := compiler.StagedRouteReleaseActivations(fixture.Artifact, fixture.Inputs.TenantID, fixture.PlanHash)
	if err != nil || len(steps) != 2 {
		t.Fatalf("read compiled stages: %v", err)
	}
	for _, step := range steps {
		id := step.Identity(fixture.Inputs.TenantID)
		if step.Scope.Platform == compiler.RoutePlatformOPNsense {
			fixture.pf = id.Scope
			raw, err := compiler.ProjectStagedRouteNodeArtifact(fixture.Artifact, id.Scope.TenantID, step.Scope, fixture.PlanHash)
			if err != nil {
				t.Fatal(err)
			}
			projected, _, err := compiler.VerifyStagedRouteNodeArtifact(raw, id.Scope.TenantID, step.Scope, id.Stage, fixture.PlanHash)
			if err != nil {
				t.Fatal(err)
			}
			fixture.plan = *projected.OPNsense.Native.Policy
		} else {
			fixture.peerKey = ed25519.NewKeyFromSeed([]byte(strings.Repeat("c", ed25519.SeedSize)))
			fixture.peerSigner = domain.NodeRecoverySigner{Scope: id.Scope,
				PublicKey: base64.RawURLEncoding.EncodeToString(fixture.peerKey.Public().(ed25519.PublicKey))}
		}
	}
	return fixture
}

func (mesh pfContinuationMeshFixture) publishAndActivate(t *testing.T, f inventoryAuthorityFixture) {
	t.Helper()
	r := controller.AtomicCommit{TenantID: mesh.Inputs.TenantID, ResourceID: mesh.Inputs.ResourceID}
	workID := makeWorkID(r.TenantID, "fixture-mesh-v1")
	keys := keysFor(f.root, r, 1, workID)
	contentDigest, artifactDigest := digestBytes(mesh.Intent.Content), digestBytes(mesh.Artifact)
	input := reverseDevicePolicyJSON(t, mesh.Inputs)
	values := []clientv3.Op{
		clientv3.OpPut(keys.current, string(reverseDevicePolicyJSON(t, currentRecord{Revision: 1, Digest: contentDigest, WorkID: workID}))),
		clientv3.OpPut(keys.identity, string(reverseDevicePolicyJSON(t, identityRecord{TenantID: r.TenantID, ResourceID: r.ResourceID, FirstWorkID: workID}))),
		clientv3.OpPut(keys.version, string(reverseDevicePolicyJSON(t, versionRecord{TenantID: r.TenantID, ResourceID: r.ResourceID, Revision: 1, Content: mesh.Intent.Content, Digest: contentDigest}))),
		clientv3.OpPut(keys.work, string(reverseDevicePolicyJSON(t, workRecord{TenantID: r.TenantID, ResourceID: r.ResourceID, Revision: 1, WorkID: workID, PlanHash: mesh.PlanHash, ArtifactDigest: artifactDigest}))),
		clientv3.OpPut(keys.audit, string(reverseDevicePolicyJSON(t, auditRecord{TenantID: r.TenantID, ResourceID: r.ResourceID, Revision: 1, WorkID: workID, ActorID: "fixture", RequestID: "fixture", RequestDigest: contentDigest}))),
		clientv3.OpPut(releaseKey(keys), string(reverseDevicePolicyJSON(t, releaseRecord{TenantID: r.TenantID, ResourceID: r.ResourceID, Revision: 1, WorkID: workID,
			InputGeneration: 1, PlanHash: mesh.PlanHash, Artifact: mesh.Artifact}))),
		clientv3.OpPut(inputsKey(keys), string(input)), clientv3.OpPut(inputGenerationKey(inputsKey(keys), 1), string(input)),
		clientv3.OpPut(inputFenceKey(inputsKey(keys)), inputFenceValue(1, input)),
		clientv3.OpPut(meshRoutingOwnerKey(f.root, mesh.pf.NodeID, mesh.pf.NamespaceID), meshRoutingOwnerValue(r)),
		clientv3.OpPut(meshRoutingOwnerKey(f.root, mesh.peerSigner.Scope.NodeID, mesh.peerSigner.Scope.NamespaceID), meshRoutingOwnerValue(r)),
	}
	if _, err := f.primary.Txn(f.ctx).Then(values...).Commit(); err != nil {
		t.Fatal(err)
	}
	for round := 0; round < 8; round++ {
		progress, err := f.store.ReconcileRoutedResource(f.ctx, RoutedResourceScope{TenantID: r.TenantID, ResourceID: r.ResourceID})
		if err != nil {
			t.Fatal(err)
		}
		if progress.Unfinished == 0 {
			return
		}
		advancePFContinuationNativeFixture(t, f, mesh.pf, f.signing, nil)
		advancePFContinuationNativeFixture(t, f, mesh.peerSigner.Scope, mesh.peerKey, nil)
	}
	t.Fatal("the existing mesh release did not activate on both nodes")
}

func advancePFContinuationNativeFixture(t *testing.T, f inventoryAuthorityFixture, scope domain.NodeRecoveryScope,
	key ed25519.PrivateKey, withholdFailure func(domain.SignedRouteStageReceipt),
) {
	t.Helper()
	for _, stage := range []domain.NativeStage{domain.PrepareEgress, domain.PrepareReturn, domain.ProtectIngress, domain.ActivateIngress} {
		current, err := f.store.CurrentRouteStage(f.ctx, scope, stage)
		if errors.Is(err, domain.ErrRouteStageNotIssued) {
			continue
		}
		if err != nil {
			t.Fatalf("read %s %s: %v", scope.NodeID, stage, err)
		}
		if current.Recorded {
			continue
		}
		p := current.Permit
		if _, err := f.store.ClaimRouteStage(f.ctx, p); err != nil {
			t.Fatalf("claim %s %s: %v", scope.NodeID, stage, err)
		}
		proof := domain.RouteStageReceipt{SchemaVersion: domain.RouteStageReceiptVersion, Permit: p,
			ObservedAt: time.Now().UTC().Format(time.RFC3339Nano), ObservationDigest: strings.Repeat("a", 64), JournalDigest: strings.Repeat("b", 64)}
		if withholdFailure != nil && stage == domain.ActivateIngress {
			proof.ObservationDigest, proof.JournalDigest = "", ""
			proof.FailureCode = domain.OPNsenseActivationDeadline
			proof.FailureSummary = domain.OPNsenseActivationFailureSummary(proof.FailureCode)
		}
		signed, err := domain.SignRouteStageReceipt(proof, key)
		if err != nil {
			t.Fatal(err)
		}
		if proof.FailureCode != "" {
			withholdFailure(signed)
			return
		}
		if err := f.store.RecordRouteStageReceipt(f.ctx, signed); err != nil {
			t.Fatalf("record %s %s: %v", scope.NodeID, stage, err)
		}
	}
}
