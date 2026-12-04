//go:build linux

package etcd

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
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
	mesh := loadPFContinuationMeshFixture(t)
	f := newInventoryAuthorityFixtureForNode(t, mesh.pf.NodeID, mesh.peerSigner)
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
	replica, err := NewFencedCommitStore(f.ctx, f.primary, f.root, f.store.writer)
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
	projection, err := compiler.DecodeDevicePolicyPreparation(*job)
	if err != nil || projection.OPNsense == nil || projection.OPNsense.Continuation == nil {
		t.Fatalf("missing continuation preflight: %v", err)
	}
	resolved, err := compiler.ResolvePreparationIntent(*job)
	if err != nil {
		t.Fatal(err)
	}
	local, err := compiler.PFContinuationLocalProgram(projection, resolved)
	if err != nil {
		t.Fatal(err)
	}
	prior, draft, err := compiler.PFContinuationDraft(scope, *projection.OPNsense.Continuation, local)
	if err != nil {
		t.Fatal(err)
	}
	facts := prior
	facts.Program, facts.ContinuationProtection = draft.Program, draft.ContinuationProtection
	facts.GroupBeforeDigest, facts.CandidateGroupDigest = prior.CandidateGroupDigest, strings.Repeat("9", 64)
	facts.NativeCandidateDigest = digestBytes(compiler.RenderOPNsensePolicy(facts.Program))
	proof, err := domain.SignPolicyPreparationResult(*job, reverseDevicePolicyJSON(t, compiler.OPNsensePolicyCapabilities{
		SchemaVersion: compiler.OPNsensePolicyCapabilitiesSchema, Preparation: facts, EnrolledExecutionVerified: true,
	}), "", f.signing)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.ReportPolicyPreparation(f.ctx, proof); err != nil {
		t.Fatalf("report continuation preflight: %v", err)
	}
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

	failed := false
	for round := 0; round < 6 && !failed; round++ {
		if _, err := f.store.ReconcileRoutedResource(f.ctx, RoutedResourceScope{TenantID: scope.TenantID, ResourceID: mesh.Inputs.ResourceID}); err != nil {
			t.Fatalf("reconcile scoped assignment: %v", err)
		}
		failed = advancePFContinuationNativeFixture(t, f, scope, f.signing, true)
	}
	if !failed {
		t.Fatal("the candidate never reached scoped activation")
	}
	after, err := f.primary.Get(f.ctx, marker)
	if err != nil || len(after.Kvs) != 1 || after.Kvs[0].ModRevision != before.Kvs[0].ModRevision ||
		!bytes.Equal(after.Kvs[0].Value, before.Kvs[0].Value) {
		t.Fatalf("failed activation replaced the original confirmation: %v", err)
	}
	peerAfter, err := f.primary.Get(f.ctx, peerPrefix, clientv3.WithPrefix())
	if err != nil || len(peerAfter.Kvs) != len(peerBefore.Kvs) {
		t.Fatalf("OpenWrt acquired a new key during PF continuation: %v", err)
	}
	for i, row := range peerBefore.Kvs {
		if !bytes.Equal(row.Key, peerAfter.Kvs[i].Key) || row.ModRevision != peerAfter.Kvs[i].ModRevision {
			t.Fatal("OpenWrt acquired a new permit or assignment")
		}
	}
	readback, found, err := f.store.LookupWork(f.ctx, controller.AtomicWorkRead{TenantID: scope.TenantID, ResourceID: target,
		WorkID: work.WorkID, AuthorizationFence: fence})
	if err != nil || !found || readback.Installation == nil {
		t.Fatalf("local Work is not readable: %+v %v", readback.Installation, err)
	}
	for _, stage := range readback.Installation.Stages {
		if stage.Stage == domain.ActivateIngress && stage.FailureCode == domain.OPNsenseActivationDeadline {
			return
		}
	}
	t.Fatalf("failure reason was not projected to the local Work: %+v", readback.Installation)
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
		advancePFContinuationNativeFixture(t, f, mesh.pf, f.signing, false)
		advancePFContinuationNativeFixture(t, f, mesh.peerSigner.Scope, mesh.peerKey, false)
	}
	t.Fatal("the existing mesh release did not activate on both nodes")
}

func advancePFContinuationNativeFixture(t *testing.T, f inventoryAuthorityFixture, scope domain.NodeRecoveryScope,
	key ed25519.PrivateKey, fail bool,
) bool {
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
		if fail && stage == domain.ActivateIngress {
			proof.ObservationDigest, proof.JournalDigest = "", ""
			proof.FailureCode = domain.OPNsenseActivationDeadline
			proof.FailureSummary = domain.OPNsenseActivationFailureSummary(proof.FailureCode)
		}
		signed, err := domain.SignRouteStageReceipt(proof, key)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.store.RecordRouteStageReceipt(f.ctx, signed); err != nil {
			t.Fatalf("record %s %s: %v", scope.NodeID, stage, err)
		}
		if proof.FailureCode != "" {
			return true
		}
	}
	return false
}
