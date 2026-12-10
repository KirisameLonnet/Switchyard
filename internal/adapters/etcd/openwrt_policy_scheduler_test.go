package etcd

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/auth/authorizer"
	"switchyard/internal/auth/commitpolicy"
	"switchyard/internal/auth/policy"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

// The controller is real and uses fresh isolated etcd processes. The native
// preflight and signed readback are fixtures. Actual fw4 behavior is tested
// independently in the personal GNS3 topology.
func TestOpenWrtPolicyAutomaticAssignmentAndReadback(t *testing.T) {
	f := newInventoryAuthorityFixture(t)
	scope := f.scope.NodeRecoveryScope
	const resource = "policy"
	const actor = "operator"
	encode := func(value any) []byte {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	write := commitpolicy.Snapshot{Schema: commitpolicy.SnapshotSchema, Tenant: scope.TenantID, Version: "fixture", Complete: true,
		Grants: []commitpolicy.Grant{{Actor: actor, Resource: resource, Operation: controller.CommitIntentOperation}}}
	read := policy.Snapshot{Tenant: scope.TenantID, Version: write.Version, Complete: true,
		Grants: []policy.Grant{{Actor: actor, Resource: resource, Operation: controller.WorkReadOperation}}}
	descriptor, err := authorizer.DescribeSnapshot(1, write, read)
	if err != nil {
		t.Fatal(err)
	}
	authKeys := keysFor(f.root, controller.AtomicCommit{TenantID: scope.TenantID}, 0, "")
	authPrefix := f.root + "/tenants/" + component(scope.TenantID) + "/auth/snapshots/"
	fence := domain.AuthFence{TenantID: scope.TenantID, AuthorityEpoch: f.head.Epoch, Generation: 1, Phase: domain.AuthFenceActive, Snapshot: descriptor}
	if _, err := f.primary.Txn(f.ctx).Then(clientv3.OpPut(authKeys.fence, string(encode(fence))), clientv3.OpPut(authKeys.epoch, f.head.Epoch),
		clientv3.OpPut(authPrefix+"commit-intent", string(encode(write))), clientv3.OpPut(authPrefix+"inventory-read", string(encode(read)))).Commit(); err != nil {
		t.Fatal(err)
	}
	auth, err := authorizer.New(f.store)
	if err != nil {
		t.Fatal(err)
	}
	service, err := controller.NewCommitService(f.store, auth)
	if err != nil {
		t.Fatal(err)
	}
	lease := domain.OpenWrtForwardLease{LeaseID: "roles", NetworkInterface: "lan"}
	input := []byte(`{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"block"},"addressGroups":[],"rules":[]}`)
	snapshot := func(kind domain.SnapshotKind, raw []byte) domain.Snapshot {
		return domain.Snapshot{Kind: kind, Version: "fixture", Digest: digestBytes(raw), Content: raw}
	}
	model := compiler.OpenWrtPolicyModel{NodeID: scope.NodeID, NamespaceID: scope.NamespaceID, OwnerTenant: scope.TenantID,
		Distribution: "ImmortalWrt", SystemVersion: "24.10.4", Target: "x86/64", NFTVersion: "1.1.1", Lease: lease,
		ForwardingBaseDigest: strings.Repeat("a", 64), ClassifierBaseDigest: strings.Repeat("b", 64),
		Sources: []domain.LinuxForwardBlock{{SubjectID: "client", Interface: "eth2", Source: netip.MustParsePrefix("10.64.10.11/32")}}}
	intent, err := compiler.AnalyzeIntentSnapshot(scope.TenantID, snapshot(domain.SnapshotIntent, input))
	if err != nil {
		t.Fatal(err)
	}
	program, err := compiler.CompileOpenWrtPolicyProgram(scope.TenantID, intent.Resolved.Policy, model)
	if err != nil {
		t.Fatal(err)
	}
	fragment, err := compiler.RenderOpenWrtPolicy(program)
	if err != nil {
		t.Fatal(err)
	}
	original := []byte("chain swy_roles {}\nchain swy_roles_cls {}\n")
	prepared := domain.OpenWrtPolicyPreparation{SchemaVersion: "switchyard.openwrt-policy-preparation.v2", OriginalDefinitions: original,
		PriorForwardDigest: strings.Repeat("c", 64), PriorClassifierDigest: strings.Repeat("d", 64),
		Expected: domain.OpenWrtForwardBlockPrior{L3Device: "eth2", NetworkDigest: strings.Repeat("e", 64),
			FirewallDigest: strings.Repeat("f", 64), DefinitionsDigest: digestBytes(original), JumpDigest: strings.Repeat("1", 64), ActiveChainDigest: model.ForwardingBaseDigest},
		ClassifierJumpDigest: strings.Repeat("2", 64), ClassifierDigest: model.ClassifierBaseDigest, RoutingDigest: strings.Repeat("3", 64),
		CandidateDefinitionsDigest: digestBytes(fragment), CandidateFW4Digest: strings.Repeat("4", 64),
		Candidate: domain.OpenWrtPolicyCandidate{NamespaceDevice: 4, NamespaceInode: 4026531840, Program: program, Paths: []domain.OpenWrtPolicyRouteLease{}}}
	capabilities := compiler.OpenWrtPolicyCapabilities{SchemaVersion: compiler.OpenWrtPolicyCapabilitiesSchema, Model: model, Preparation: prepared}
	inventory := []byte(`{"schemaVersion":"switchyard.compile-inventory.v1","complete":true,"ingress":[{"tenantId":"tenant","subjectId":"client","nodeId":"router","namespaceId":"root","interface":"eth2","sources":["10.64.10.11/32"]}]}`)
	sources := []byte(`{"schemaVersion":"switchyard.compile-rule-sources.v1","tenantId":"tenant","sources":[]}`)
	inputs := domain.CompilationInputs{TenantID: scope.TenantID, ResourceID: resource, Generation: 1,
		Inventory: snapshot(domain.SnapshotInventory, inventory), Capabilities: snapshot(domain.SnapshotCapabilities, encode(capabilities)),
		Sources: snapshot(domain.SnapshotSources, sources)}
	if err := f.store.RegisterCompilationInputs(f.ctx, encode(inputs)); err != nil {
		t.Fatal(err)
	}
	hash, err := service.PreviewPlan(f.ctx, controller.PreviewIntentRequest{ActorID: actor,
		TenantID: scope.TenantID, ResourceID: resource, CreateIfAbsent: true, Candidate: input})
	if err != nil {
		t.Fatal(err)
	}
	work, err := service.Submit(f.ctx, controller.CommitRequest{ActorID: actor, TenantID: scope.TenantID, ResourceID: resource,
		RequestID: "first", IdempotencyKey: "first", Precondition: controller.CreateIfAbsent, Content: input, PlanHash: hash})
	if err != nil {
		t.Fatal(err)
	}
	works, err := controller.NewWorkQueryService(f.store, auth)
	if err != nil {
		t.Fatal(err)
	}
	expectWork := func(phase domain.RoutedInstallPhase, health domain.RoleBindingNativeHealth) {
		t.Helper()
		row, err := works.Get(f.ctx, controller.WorkQueryRequest{ActorID: actor, TenantID: scope.TenantID, ResourceID: resource, WorkID: work.WorkID})
		if err != nil || row.Installation == nil || len(row.Installation.Nodes) != 1 ||
			row.Installation.Phase != phase || row.Installation.Nodes[0].NativeHealth != health {
			t.Fatalf("unexpected installation/readback status: %+v %v", row.Installation, err)
		}
	}
	expectWork(domain.RoutedInstallAwaiting, "")
	resourceScope := RoutedResourceScope{TenantID: scope.TenantID, ResourceID: resource}
	reconcile := func(unfinished int) {
		t.Helper()
		state, err := f.store.ReconcileRoutedResource(f.ctx, resourceScope)
		if err != nil || state.Unfinished != unfinished || state.Blocked != 0 {
			t.Fatalf("schedule did not reconcile exact Work: %+v %v", state, err)
		}
	}
	reconcile(1)
	node, err := OpenNodeBlockAuthority(f.ctx, f.authority, f.headKey, f.authorityID, f.head.AuthorityID, f.head.Epoch, Timeouts{})
	if err != nil {
		t.Fatal(err)
	}
	feed, err := NewOpenWrtPolicyFeed(node, f.primary, f.root, scope, lease.LeaseID)
	if err != nil {
		t.Fatal(err)
	}
	cursor, err := feed.Read(f.ctx)
	if err != nil || cursor.Permit == nil || cursor.Receipt != nil {
		t.Fatalf("node could not discover the scoped assignment: %+v %v", cursor, err)
	}
	permit := *cursor.Permit
	if permit.ReleaseWorkID != work.WorkID || permit.PlanHash != hash || permit.TargetRevision != 1 {
		t.Fatal("node discovery returned unrelated Work")
	}
	reconcile(1)
	assigned, err := feed.ReadAssignment(f.ctx, permit)
	if err != nil || assigned.Permit != permit || len(assigned.Artifact) == 0 {
		t.Fatalf("node could not read the unchanged scoped projection: %v", err)
	}
	makeProof := func(p domain.InitialBlockPermit) domain.SignedOpenWrtRoutedInstallation {
		t.Helper()
		proof, err := domain.SignOpenWrtRoutedInstallation(domain.OpenWrtRoutedInstallation{
			SchemaVersion: domain.OpenWrtPolicyReceiptVersion, AuthorityID: f.head.AuthorityID, AuthorityGeneration: f.head.Generation, Permit: p,
			ForwardDigest: strings.Repeat("5", 64), ClassifierDigest: strings.Repeat("6", 64), DefinitionsDigest: prepared.CandidateDefinitionsDigest,
			ForwardJumpDigest: prepared.Expected.JumpDigest, ClassifierJumpDigest: prepared.ClassifierJumpDigest,
			RoutingDigest: prepared.RoutingDigest, ReplyDigest: prepared.RoutingDigest, ManagementDigest: strings.Repeat("7", 64),
		}, f.signing)
		if err != nil {
			t.Fatal(err)
		}
		return proof
	}
	forged := permit
	forged.OperationID += "-wrong"
	if err := f.store.RecordOpenWrtRoutedInstallation(f.ctx, makeProof(forged)); !errors.Is(err, domain.ErrOpenWrtRoutedReceipt) {
		t.Fatalf("receipt for an unissued operation was accepted: %v", err)
	}
	proof := makeProof(permit)
	for range 2 {
		if err := f.store.RecordOpenWrtRoutedInstallation(f.ctx, proof); err != nil {
			t.Fatal(err)
		}
	}
	reconcile(0)
	expectWork(domain.RoutedInstallConfirmed, domain.RoleBindingHealthUnobserved)
	cursor, err = feed.Read(f.ctx)
	if err != nil || cursor.Receipt == nil || *cursor.Receipt != proof {
		t.Fatalf("follow read did not return the exact acknowledged receipt: %+v %v", cursor, err)
	}
	observed := domain.OpenWrtPolicyReadiness{SchemaVersion: domain.OpenWrtPolicyReadinessVersion, AuthorityID: f.head.AuthorityID,
		AuthorityGeneration: f.head.Generation, Permit: permit, ReceiptDigest: digestBytes(encode(proof)),
		ObservedAt: time.Now().UTC().Format(time.RFC3339Nano), Matched: true}
	sign := func(o domain.OpenWrtPolicyReadiness) domain.SignedOpenWrtPolicyReadiness {
		t.Helper()
		value, err := domain.SignOpenWrtPolicyReadiness(o, f.signing)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	unrelated := observed
	unrelated.ReceiptDigest = strings.Repeat("0", 64)
	if err := f.store.RecordOpenWrtPolicyReadiness(f.ctx, sign(unrelated)); !errors.Is(err, domain.ErrOpenWrtPolicyReadiness) {
		t.Fatalf("readback against unrelated receipt was accepted: %v", err)
	}
	if err := f.store.RecordOpenWrtPolicyReadiness(f.ctx, sign(observed)); err != nil {
		t.Fatal(err)
	}
	expectWork(domain.RoutedInstallConfirmed, domain.RoleBindingHealthFresh)
	unavailable := observed
	unavailable.Matched = false
	unavailable.ObservedAt = time.Now().UTC().Format(time.RFC3339Nano)
	if err := f.store.RecordOpenWrtPolicyReadiness(f.ctx, sign(unavailable)); err != nil {
		t.Fatal(err)
	}
	expectWork(domain.RoutedInstallConfirmed, domain.RoleBindingHealthUnknown)
	if err := f.store.RecordOpenWrtPolicyReadiness(f.ctx, sign(observed)); !errors.Is(err, domain.ErrOpenWrtPolicyReadiness) {
		t.Fatalf("out-of-order positive observation overwrote newer unavailability: %v", err)
	}
}
