package etcd

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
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

func egressTargetSourceFixture(t *testing.T, node, namespace string) (domain.CompilationInputs, domain.InventoryEgressCandidate) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "internal", "compiler", "testdata", "egress-target-inputs.json"))
	if err != nil {
		t.Fatal(err)
	}
	var input domain.CompilationInputs
	if json.Unmarshal(raw, &input) != nil {
		t.Fatal("invalid egress source fixture")
	}
	load := func() []domain.InventoryEgressCandidate {
		t.Helper()
		seed, _ := json.Marshal(map[string]any{"schemaVersion": "switchyard.intent.v1", "tenantId": input.TenantID, "defaultAction": map[string]string{"kind": "block"}, "rules": []string{}, "addressGroups": []string{}})
		version, snapshots, err := releaseSnapshots(input, 1, seed)
		if err != nil {
			t.Fatal(err)
		}
		rows, err := compiler.InventoryEgressCatalog(input.TenantID, version, snapshots)
		if err != nil {
			t.Fatal(err)
		}
		return rows
	}
	var selected domain.InventoryEgressCandidate
	for _, row := range load() {
		if row.Platform == "linux" {
			selected = row
			break
		}
	}
	if selected.EgressID == "" {
		t.Fatal("fixture has no Linux candidate")
	}
	quote := func(value string) string { raw, _ := json.Marshal(value); return string(raw) }
	for _, snapshot := range []*domain.Snapshot{&input.Inventory, &input.Capabilities, &input.Sources} {
		snapshot.Content = []byte(strings.NewReplacer(quote(selected.NodeID), quote(node), quote(selected.NamespaceID), quote(namespace)).Replace(string(snapshot.Content)))
		snapshot.Digest = digestBytes(snapshot.Content)
	}
	for _, row := range load() {
		if row.Platform == "linux" && row.NodeID == node && row.NamespaceID == namespace {
			return input, row
		}
	}
	t.Fatal("mapped candidate disappeared")
	return domain.CompilationInputs{}, domain.InventoryEgressCandidate{}
}

func TestEgressTargetAuthorityPinsInputsIdentityAndReadGrants(t *testing.T) {
	f := newInventoryAuthorityFixture(t)
	encode := func(value any) []byte {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	input, row := egressTargetSourceFixture(t, f.scope.NodeID, f.scope.NamespaceID)
	resource := domain.EgressTargetResourceID(f.scope.TenantID, "稳定出口")
	publish := func(generation uint64, catalogue, observation, commit bool) {
		t.Helper()
		c := commitpolicy.Snapshot{Schema: commitpolicy.SnapshotSchema, Tenant: f.scope.TenantID, Version: time.Now().UTC().Format(time.RFC3339Nano), Complete: true, Grants: []commitpolicy.Grant{}}
		if commit {
			c.Grants = append(c.Grants, commitpolicy.Grant{Actor: "owner", Resource: resource, Operation: controller.CommitIntentOperation})
		}
		r := policy.Snapshot{Tenant: f.scope.TenantID, Version: c.Version, Complete: true, Grants: []policy.Grant{}}
		for _, op := range []string{controller.IntentReadOperation, controller.WorkReadOperation, controller.WorkArtifactReadOperation} {
			r.Grants = append(r.Grants, policy.Grant{Actor: "owner", Resource: resource, Operation: op})
		}
		if catalogue {
			r.Grants = append(r.Grants, policy.Grant{Actor: "owner", Resource: input.ResourceID, Operation: domain.AuthOperationInventoryEgressList})
		}
		if observation {
			r.Grants = append(r.Grants, policy.Grant{Actor: "owner", Resource: f.scope.NodeID, Operation: domain.AuthOperationInventoryObservationRead})
		}
		descriptor, err := authorizer.DescribeSnapshot(generation, c, r)
		if err != nil {
			t.Fatal(err)
		}
		fence := domain.AuthFence{TenantID: f.scope.TenantID, AuthorityEpoch: f.head.Epoch, Generation: generation, Phase: domain.AuthFenceActive, Snapshot: descriptor}
		keys := keysFor(f.root, controller.AtomicCommit{TenantID: f.scope.TenantID}, 0, "")
		prefix := f.root + "/tenants/" + component(f.scope.TenantID) + "/auth/snapshots/"
		if _, err := f.primary.Txn(f.ctx).Then(clientv3.OpPut(keys.fence, string(encode(fence))), clientv3.OpPut(keys.epoch, f.head.Epoch), clientv3.OpPut(prefix+"commit-intent", string(encode(c))), clientv3.OpPut(prefix+"inventory-read", string(encode(r)))).Commit(); err != nil {
			t.Fatal(err)
		}
	}
	publish(1, false, false, true)
	auth, err := authorizer.New(f.store)
	if err != nil {
		t.Fatal(err)
	}
	first, err := controller.NewCommitService(f.store, auth)
	if err != nil {
		t.Fatal(err)
	}
	peerStore, err := NewFencedCommitStore(f.ctx, f.primary, f.root, f.store.writer, Timeouts{})
	if err != nil {
		t.Fatal(err)
	}
	second, err := controller.NewCommitService(peerStore, auth)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.RegisterCompilationInputs(f.ctx, encode(input)); err != nil {
		t.Fatal(err)
	}
	o := f.observation(t, uuid.NewString(), "", 1, time.Now().UTC()).Observation
	o.Snapshot.NativeVersion = "fixture-linux-v1"
	o.Snapshot.Interfaces[0].NativeName = row.NativeInterface
	o.Snapshot.Interfaces[0].AddressFamilies = []string{row.Family}
	o.SnapshotHash = hashInventorySnapshot(t, o.Snapshot)
	proof := f.sign(t, o)
	if err := f.store.RecordInventoryObservation(f.ctx, f.scope.NodeRecoveryScope, proof); err != nil {
		t.Fatal(err)
	}
	ref := domain.InventoryInterfaceReference{Scope: f.scope, Source: f.source, InterfaceID: o.Snapshot.Interfaces[0].InterfaceID}
	if _, err := f.store.ConfirmInventoryInterface(f.ctx, encode(domain.InventoryConfirmationRequest{Reference: ref, OperationID: "egress-consent", ObservationSHA256: digestBytes(encode(proof))})); err != nil {
		t.Fatal(err)
	}
	target := domain.EgressTargetIntent{SchemaVersion: domain.EgressTargetIntentVersion, TenantID: f.scope.TenantID, EgressID: "稳定出口", Alias: "与原生名称分开的别名", Input: domain.EgressInputReference{ResourceID: input.ResourceID, Generation: input.Generation, Digest: digestBytes(encode(input))}, Interface: ref, ConfirmationRevision: 1,
		Targets: []domain.EgressCandidateReference{{CandidateID: row.EgressID, LeaseID: row.LeaseID, Family: row.Family, SubjectID: row.SubjectID}}}
	previewRequest := controller.PreviewIntentRequest{TenantID: target.TenantID, ResourceID: resource, ActorID: "owner", CreateIfAbsent: true, Candidate: encode(target)}
	if _, err := first.PreviewEgressTarget(f.ctx, previewRequest); !errors.Is(err, controller.ErrForbidden) {
		t.Fatalf("commit grant implied catalogue/node read: %v", err)
	}
	publish(2, true, false, true)
	if _, err := first.PreviewEgressTarget(f.ctx, previewRequest); !errors.Is(err, controller.ErrForbidden) {
		t.Fatalf("catalogue grant implied node read: %v", err)
	}
	publish(3, true, true, true)
	preview, err := first.PreviewEgressTarget(f.ctx, previewRequest)
	if err != nil {
		t.Fatal(err)
	}
	request := controller.CommitRequest{TenantID: target.TenantID, ResourceID: resource, ActorID: "owner", RequestID: "create-target", IdempotencyKey: "create-target", Precondition: controller.CreateIfAbsent, Content: previewRequest.Candidate, PlanHash: preview.PlanHash}
	created, err := first.SubmitEgressTarget(f.ctx, request)
	if err != nil || created.Revision != 1 {
		t.Fatalf("target commit: %+v %v", created, err)
	}
	if replay, err := second.SubmitEgressTarget(f.ctx, request); err != nil || replay != created {
		t.Fatalf("target exact replay: %+v %v", replay, err)
	}
	readRequest := controller.EgressTargetReadRequest{TenantID: target.TenantID, EgressID: target.EgressID, ActorID: "owner"}
	read, err := second.GetEgressTarget(f.ctx, readRequest)
	if err != nil || read.Revision != 1 {
		t.Fatalf("target read: %+v %v", read, err)
	}
	plan, err := compiler.VerifyEgressTargetRelease(read.Compilation, target.TenantID, resource, read.PlanHash)
	if err != nil || plan.Resolved.Endpoints[0].NativeInterface != row.NativeInterface || plan.Resolved.Intent.Alias == row.NativeInterface {
		t.Fatalf("frozen target projection: %v", err)
	}
	if scheduled, err := f.store.ReconcileRoutedResource(f.ctx, RoutedResourceScope{TenantID: target.TenantID, ResourceID: resource}); err != nil || scheduled.Blocked != 0 || scheduled.Unfinished != 0 {
		t.Fatalf("target definition became native routing: %+v %v", scheduled, err)
	}
	workService, err := controller.NewWorkQueryService(peerStore, auth)
	if err != nil {
		t.Fatal(err)
	}
	work, err := workService.GetArtifact(f.ctx, controller.WorkQueryRequest{TenantID: target.TenantID, ResourceID: resource, ActorID: "owner", WorkID: created.WorkID})
	if err != nil || work.Artifact == nil || work.Installation != nil || work.RoleBindingInstallation != nil {
		t.Fatalf("configuration target Work: %+v %v", work, err)
	}
	target.Alias = "显式后继别名"
	previewRequest.CreateIfAbsent, previewRequest.ExpectedRevision, previewRequest.Candidate = false, 1, encode(target)
	stale, err := first.PreviewEgressTarget(f.ctx, previewRequest)
	if err != nil {
		t.Fatal(err)
	}
	input.Generation++
	if err := f.store.RegisterCompilationInputs(f.ctx, encode(input)); err != nil {
		t.Fatal(err)
	}
	update := controller.CommitRequest{TenantID: target.TenantID, ResourceID: resource, ActorID: "owner", RequestID: "update-target", IdempotencyKey: "stale-target", Precondition: controller.UpdateRevision, ExpectedRevision: 1, Content: previewRequest.Candidate, PlanHash: stale.PlanHash}
	if _, err := first.SubmitEgressTarget(f.ctx, update); !errors.Is(err, controller.ErrPlanRejected) {
		t.Fatalf("stale source generation committed: %v", err)
	}
	target.Input.Generation, target.Input.Digest = input.Generation, digestBytes(encode(input))
	previewRequest.Candidate = encode(target)
	fresh, err := second.PreviewEgressTarget(f.ctx, previewRequest)
	if err != nil {
		t.Fatal(err)
	}
	update.Content, update.PlanHash, update.IdempotencyKey = previewRequest.Candidate, fresh.PlanHash, "fresh-target"
	updated, err := second.SubmitEgressTarget(f.ctx, update)
	if err != nil || updated.Revision != 2 {
		t.Fatalf("target successor: %+v %v", updated, err)
	}
	// A new source report with an unchanged interface must not churn a plan.
	stable, err := second.PreviewEgressTarget(f.ctx, controller.PreviewIntentRequest{TenantID: target.TenantID, ResourceID: resource, ActorID: "owner", ExpectedRevision: 2, Candidate: encode(target)})
	if err != nil {
		t.Fatal(err)
	}
	o.Sequence++
	o.ObservedAt = time.Now().UTC().Format(time.RFC3339Nano)
	proof = f.sign(t, o)
	if err := f.store.RecordInventoryObservation(f.ctx, f.scope.NodeRecoveryScope, proof); err != nil {
		t.Fatal(err)
	}
	again, err := first.PreviewEgressTarget(f.ctx, controller.PreviewIntentRequest{TenantID: target.TenantID, ResourceID: resource, ActorID: "owner", ExpectedRevision: 2, Candidate: encode(target)})
	if err != nil || stable.PlanHash != again.PlanHash {
		t.Fatalf("unchanged source heartbeat churned semantic preview: %v", err)
	}
	publish(4, false, false, true)
	if replay, err := first.SubmitEgressTarget(f.ctx, update); err != nil || replay != updated {
		t.Fatalf("historical replay re-read current source grants: %+v %v", replay, err)
	}
	if _, err := second.PreviewEgressTarget(f.ctx, controller.PreviewIntentRequest{TenantID: target.TenantID, ResourceID: resource, ActorID: "owner", ExpectedRevision: 2, Candidate: encode(target)}); !errors.Is(err, controller.ErrForbidden) {
		t.Fatalf("new preview used revoked source grants: %v", err)
	}
	publish(5, true, true, false)
	if _, err := first.SubmitEgressTarget(f.ctx, update); !errors.Is(err, controller.ErrForbidden) {
		t.Fatalf("revoked target grant replayed: %v", err)
	}
	t.Log("real dual authority: separately authorized source catalogue/node observation, pinned input generation/digest and signed confirmed interface, target CAS/Work/read/replay, unchanged-heartbeat stability, no native routing and revoked grants")
}
