package etcd

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	clientv3 "go.etcd.io/etcd/client/v3"
	"switchyard/internal/auth/authorizer"
	"switchyard/internal/auth/commitpolicy"
	"switchyard/internal/auth/policy"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

func TestRoleBindingReleasePreviewCommitCASAndUnbind(t *testing.T) {
	testRoleBindingRelease(t, false)
}

func TestRoleBindingExpiredInstallationReconciliation(t *testing.T) {
	testRoleBindingRelease(t, true)
}

func testRoleBindingRelease(t *testing.T, expiredReconciliation bool) {
	f := newInventoryAuthorityFixture(t)
	encode := func(value any) []byte {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	subject := domain.RoleBindingSubject{TenantID: f.scope.TenantID, NodeID: f.scope.NodeID, IngressPointID: f.scope.IngressPointID, SubjectID: "bound-aggregate"}
	resource := domain.RoleBindingResourceID(subject)
	const policyResource = "policy-package"
	authKeys := keysFor(f.root, controller.AtomicCommit{TenantID: f.scope.TenantID}, 0, "")
	publishGrants := func(generation uint64, allowCommit, allowPolicyRead bool) {
		t.Helper()
		commit := commitpolicy.Snapshot{Schema: commitpolicy.SnapshotSchema, Tenant: f.scope.TenantID, Version: time.Now().UTC().Format(time.RFC3339Nano), Complete: true, Grants: []commitpolicy.Grant{{Actor: "writer-only", Resource: resource, Operation: controller.CommitIntentOperation}}}
		if allowCommit {
			for _, id := range []string{resource, policyResource} {
				commit.Grants = append(commit.Grants, commitpolicy.Grant{Actor: "owner", Resource: id, Operation: controller.CommitIntentOperation})
			}
		}
		read := policy.Snapshot{Tenant: f.scope.TenantID, Version: commit.Version, Complete: true, Grants: []policy.Grant{{Actor: "owner", Resource: resource, Operation: controller.IntentReadOperation}}}
		read.Grants = append(read.Grants, policy.Grant{Actor: "owner", Resource: resource, Operation: controller.WorkReadOperation})
		if allowPolicyRead {
			read.Grants = append(read.Grants, policy.Grant{Actor: "owner", Resource: policyResource, Operation: controller.IntentReadOperation})
		}
		descriptor, err := authorizer.DescribeSnapshot(generation, commit, read)
		if err != nil {
			t.Fatal(err)
		}
		fence := domain.AuthFence{TenantID: f.scope.TenantID, AuthorityEpoch: f.head.Epoch, Generation: generation, Phase: domain.AuthFenceActive, Snapshot: descriptor}
		prefix := f.root + "/tenants/" + component(f.scope.TenantID) + "/auth/snapshots/"
		if _, err := f.primary.Txn(f.ctx).Then(clientv3.OpPut(authKeys.fence, string(encode(fence))), clientv3.OpPut(authKeys.epoch, f.head.Epoch), clientv3.OpPut(prefix+"commit-intent", string(encode(commit))), clientv3.OpPut(prefix+"inventory-read", string(encode(read)))).Commit(); err != nil {
			t.Fatal(err)
		}
	}
	publishGrants(1, true, true)
	auth, err := authorizer.New(f.store)
	if err != nil {
		t.Fatal(err)
	}
	first, err := controller.NewCommitService(f.store, auth)
	if err != nil {
		t.Fatal(err)
	}
	replicaStore, err := NewFencedCommitStore(f.ctx, f.primary, f.root, f.store.writer, Timeouts{})
	if err != nil {
		t.Fatal(err)
	}
	second, err := controller.NewCommitService(replicaStore, auth)
	if err != nil {
		t.Fatal(err)
	}
	policyBytes := encode(map[string]any{"schemaVersion": "switchyard.intent.v1", "tenantId": f.scope.TenantID, "defaultAction": map[string]string{"kind": "block"}, "rules": []any{}, "addressGroups": []any{}})
	policyRequest := controller.CommitRequest{TenantID: f.scope.TenantID, ResourceID: policyResource, ActorID: "owner", RequestID: "policy-create", IdempotencyKey: "policy-create", Precondition: controller.CreateIfAbsent, Content: policyBytes}
	if result, err := first.Submit(f.ctx, policyRequest); err != nil || result.Revision != 1 {
		t.Fatalf("policy fixture: %+v %v", result, err)
	}
	if err := f.store.RegisterIngressSubject(f.ctx, encode(IngressSubjectRegistration{TenantID: subject.TenantID, NodeID: subject.NodeID, IngressPointID: subject.IngressPointID, SubjectID: subject.SubjectID})); err != nil {
		t.Fatal(err)
	}
	o := f.observation(t, uuid.NewString(), "", 1, time.Now().UTC().Add(-10*time.Second)).Observation
	o.Snapshot.NativeVersion = "fixture Linux v1"
	o.Snapshot.Visibility = domain.SubjectVisibilityUnknown
	o.SnapshotHash = hashInventorySnapshot(t, o.Snapshot)
	proof := f.sign(t, o)
	if err := f.store.RecordInventoryObservation(f.ctx, f.scope.NodeRecoveryScope, proof); err != nil {
		t.Fatal(err)
	}
	ref := domain.InventoryInterfaceReference{Scope: f.scope, Source: f.source, InterfaceID: o.Snapshot.Interfaces[0].InterfaceID}
	if _, err := f.store.ConfirmInventoryInterface(f.ctx, encode(domain.InventoryConfirmationRequest{Reference: ref, OperationID: "binding-consent", ObservationSHA256: digestBytes(encode(proof))})); err != nil {
		t.Fatal(err)
	}
	inputs := bindingInputFixture(t, subject, ref, "lan0", "bound_chain")
	if err := f.store.RegisterCompilationInputs(f.ctx, encode(inputs)); err != nil {
		t.Fatal(err)
	}
	facts, err := compiler.ReadLinuxAggregateBindingInputs(inputs)
	if err != nil {
		t.Fatal(err)
	}
	reference := domain.RoleBindingPolicy{TenantID: f.scope.TenantID, ResourceID: policyResource, Revision: 1, Digest: digestBytes(policyBytes)}
	binding := domain.RoleBindingIntent{SchemaVersion: domain.RoleBindingIntentVersion, Subject: subject, Managed: true, Policy: &reference, Management: &domain.RoleBindingManagement{Interface: ref, ConfirmationRevision: 1, Visibility: domain.SubjectAggregate, InternetDestinations: facts.AllowedScope.InternetDestinations, InternalDestinations: facts.AllowedScope.InternalDestinations, ManagementDestinations: facts.AllowedScope.ManagementDestinations}}
	previewRequest := controller.PreviewIntentRequest{TenantID: f.scope.TenantID, ResourceID: resource, ActorID: "owner", Candidate: encode(binding), CreateIfAbsent: true}
	preview, err := first.PreviewRoleBinding(f.ctx, previewRequest)
	if err != nil || preview.PlanHash == "" || preview.Change.Kind != domain.RoleBindingBind {
		t.Fatalf("binding preview: %+v %v", preview, err)
	}
	request := controller.CommitRequest{TenantID: f.scope.TenantID, ResourceID: resource, ActorID: "writer-only", RequestID: "write-only", IdempotencyKey: "write-only", Precondition: controller.CreateIfAbsent, Content: previewRequest.Candidate, PlanHash: preview.PlanHash}
	if _, err := first.SubmitRoleBinding(f.ctx, request); !errors.Is(err, controller.ErrForbidden) {
		t.Fatalf("commit grant borrowed policy-read authority: %v", err)
	}
	request.ActorID = "owner"
	request.RequestID = "binding-first"
	request.IdempotencyKey = "binding-first"
	if _, err := first.Submit(f.ctx, request); !errors.Is(err, controller.ErrInvalidRequest) {
		t.Fatalf("ordinary policy operation wrote binding resource: %v", err)
	}
	committed, err := first.SubmitRoleBinding(f.ctx, request)
	if err != nil || committed.Revision != 1 {
		t.Fatalf("binding submit: %+v %v", committed, err)
	}
	if replay, err := second.SubmitRoleBinding(f.ctx, request); err != nil || replay != committed {
		t.Fatalf("cross-instance replay: %+v %v", replay, err)
	}
	keys := keysFor(f.root, controller.AtomicCommit{TenantID: f.scope.TenantID, ResourceID: resource}, committed.Revision, committed.WorkID)
	rows, err := f.primary.Txn(f.ctx).Then(clientv3.OpGet(keys.version), clientv3.OpGet(keys.work), clientv3.OpGet(keys.audit), clientv3.OpGet(releaseKey(keys))).Commit()
	if err != nil {
		t.Fatal(err)
	}
	history, err := transactionReads(rows.Responses, 4)
	if err != nil || verifyHistory(history, f.scope.TenantID, resource, 1, committed.WorkID, digestBytes(request.Content), "") != nil {
		t.Fatalf("atomic work/audit/release provenance: %v", err)
	}
	if expiredReconciliation {
		verifyExpiredBindingReconciliation(t, f, committed, preview)
		return
	}
	installation := verifyBindingInstallationAssignment(t, f, committed, preview)
	policyRequest.Precondition = controller.UpdateRevision
	policyRequest.ExpectedRevision = 1
	policyRequest.IdempotencyKey = "policy-update"
	policyRequest.RequestID = "policy-update"
	policyRequest.Content = append(bytes.Clone(policyBytes), ' ')
	if result, err := second.Submit(f.ctx, policyRequest); err != nil || result.Revision != 2 {
		t.Fatalf("template update: %+v %v", result, err)
	}
	previewRequest.CreateIfAbsent = false
	previewRequest.ExpectedRevision = 1
	retained, err := second.PreviewRoleBinding(f.ctx, previewRequest)
	if err != nil {
		t.Fatal(err)
	}
	old, err := compiler.VerifyRoleBindingRelease(retained.Compilation, f.scope.TenantID, resource, retained.PlanHash)
	if err != nil || old.IR.Binding.Policy.Revision != 1 || old.IR.Policy.Digest != reference.Digest {
		t.Fatalf("template update implicitly replaced binding: %v", err)
	}
	reference.Revision = 2
	reference.Digest = digestBytes(policyRequest.Content)
	binding.Policy = &reference
	previewRequest.Candidate = encode(binding)
	rebind, err := first.PreviewRoleBinding(f.ctx, previewRequest)
	if err != nil || rebind.Change.Kind != domain.RoleBindingRebind {
		t.Fatalf("rebind preview: %+v %v", rebind, err)
	}
	race := request
	race.Precondition = controller.UpdateRevision
	race.ExpectedRevision = 1
	race.Content = previewRequest.Candidate
	race.PlanHash = rebind.PlanHash
	type outcome struct {
		request controller.CommitRequest
		result  controller.CommitResult
		err     error
	}
	results := make(chan outcome, 2)
	for index, service := range []*controller.CommitService{first, second} {
		r := race
		if index == 0 {
			r.IdempotencyKey = "rebind-a"
		} else {
			r.IdempotencyKey = "rebind-b"
		}
		r.RequestID = r.IdempotencyKey
		go func() { result, err := service.SubmitRoleBinding(f.ctx, r); results <- outcome{r, result, err} }()
	}
	wins, conflicts := 0, 0
	for range 2 {
		out := <-results
		if out.err == nil && out.result.Revision == 2 {
			wins++
		} else if errors.Is(out.err, controller.ErrRevisionConflict) {
			conflicts++
		} else {
			t.Fatalf("unexpected concurrent result: %+v %v", out.result, out.err)
		}
	}
	if wins != 1 || conflicts != 1 {
		t.Fatalf("same baseline accepted twice: wins=%d conflicts=%d", wins, conflicts)
	}
	o.Sequence++
	o.ObservedAt = time.Now().UTC().Add(-9 * time.Second).Format(time.RFC3339Nano)
	o.Snapshot.Interfaces = []domain.InventoryInterface{}
	o.SnapshotHash = hashInventorySnapshot(t, o.Snapshot)
	if err := f.store.RecordInventoryObservation(f.ctx, f.scope.NodeRecoveryScope, f.sign(t, o)); err != nil {
		t.Fatal(err)
	}
	if replay, err := second.SubmitRoleBinding(f.ctx, request); err != nil || replay != committed {
		t.Fatalf("historical replay asserted current capability: %+v %v", replay, err)
	}
	publishGrants(2, true, false)
	unbound := domain.RoleBindingIntent{SchemaVersion: domain.RoleBindingIntentVersion, Subject: subject, Managed: false}
	previewRequest.ExpectedRevision = 2
	previewRequest.Candidate = encode(unbound)
	unbinding, err := first.PreviewRoleBinding(f.ctx, previewRequest)
	if err != nil || unbinding.Change.Kind != domain.RoleBindingUnbind {
		t.Fatalf("offline unbind needed a live source or policy-read grant: %+v %v", unbinding, err)
	}
	clearRequest := request
	clearRequest.Precondition = controller.UpdateRevision
	clearRequest.ExpectedRevision = 2
	clearRequest.IdempotencyKey = "unbind"
	clearRequest.RequestID = "unbind"
	clearRequest.Content = previewRequest.Candidate
	clearRequest.PlanHash = unbinding.PlanHash
	cleared, err := second.SubmitRoleBinding(f.ctx, clearRequest)
	if err != nil || cleared.Revision != 3 {
		t.Fatalf("unbind submit: %+v %v", cleared, err)
	}
	verifyBindingInstallationSuccessor(t, f, installation, cleared, unbinding)
	publishGrants(3, false, false)
	if _, err := first.SubmitRoleBinding(f.ctx, clearRequest); !errors.Is(err, controller.ErrForbidden) {
		t.Fatalf("revoked writer replayed a prior result: %v", err)
	}
	t.Log("two controller/store instances used actual independent etcd authorities for frozen policy preview, exact replay, revision CAS, atomic publication/audit and owned unbind after source loss; no serve or native installation was implied")
}
