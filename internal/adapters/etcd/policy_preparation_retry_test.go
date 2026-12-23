package etcd

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/auth/authorizer"
	"switchyard/internal/auth/commitpolicy"
	"switchyard/internal/auth/policy"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

func TestAutomatedPolicyPreparationReplacesTerminalJobs(t *testing.T) {
	f := newInventoryAuthorityFixture(t)
	scope := f.scope.NodeRecoveryScope
	const resource, actor, operation = "policy", "refresh-actor", "prep-candidate"
	encode := func(value any) []byte {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	snapshot := func(kind domain.SnapshotKind, raw []byte) domain.Snapshot {
		return domain.Snapshot{Kind: kind, Version: "fixture", Digest: digestBytes(raw), Content: raw}
	}
	// Each call publishes a new authorization generation and returns its fence.
	authorize := func(generation uint64) domain.AuthFencePreconditions {
		t.Helper()
		write := commitpolicy.Snapshot{Schema: commitpolicy.SnapshotSchema, Tenant: scope.TenantID, Version: "fixture", Complete: true,
			Grants: []commitpolicy.Grant{{Actor: actor, Resource: resource, Operation: controller.CommitIntentOperation}}}
		read := policy.Snapshot{Tenant: scope.TenantID, Version: write.Version, Complete: true,
			Grants: []policy.Grant{{Actor: actor, Resource: resource, Operation: controller.WorkReadOperation}}}
		descriptor, err := authorizer.DescribeSnapshot(generation, write, read)
		if err != nil {
			t.Fatal(err)
		}
		keys := keysFor(f.root, controller.AtomicCommit{TenantID: scope.TenantID}, 0, "")
		prefix := f.root + "/tenants/" + component(scope.TenantID) + "/auth/snapshots/"
		fence := domain.AuthFence{TenantID: scope.TenantID, AuthorityEpoch: f.head.Epoch, Generation: generation, Phase: domain.AuthFenceActive, Snapshot: descriptor}
		if _, err := f.primary.Txn(f.ctx).Then(clientv3.OpPut(keys.fence, string(encode(fence))), clientv3.OpPut(keys.epoch, f.head.Epoch),
			clientv3.OpPut(prefix+"commit-intent", string(encode(write))), clientv3.OpPut(prefix+"inventory-read", string(encode(read)))).Commit(); err != nil {
			t.Fatal(err)
		}
		auth, err := authorizer.New(f.store)
		if err != nil {
			t.Fatal(err)
		}
		grant, err := auth.AuthorizeCommit(f.ctx, actor, scope.TenantID, resource)
		if err != nil {
			t.Fatal(err)
		}
		preconditions, err := controller.AuthorizeFenceUse(grant.Fence, grant.Epoch, domain.AuthUseRequest{TenantID: scope.TenantID,
			ResourceID: resource, ActorID: actor, Operation: controller.CommitIntentOperation}, grant.Decision)
		if err != nil {
			t.Fatal(err)
		}
		return preconditions
	}
	content := []byte(`{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"block"},"addressGroups":[],"rules":[]}`)
	model := compiler.OpenWrtPolicyModel{NodeID: scope.NodeID, NamespaceID: scope.NamespaceID, OwnerTenant: scope.TenantID,
		Distribution: "ImmortalWrt", SystemVersion: "24.10.4", Target: "x86/64", NFTVersion: "1.1.1",
		Lease:                domain.OpenWrtForwardLease{LeaseID: "roles", NetworkInterface: "lan"},
		ForwardingBaseDigest: strings.Repeat("a", 64), ClassifierBaseDigest: strings.Repeat("b", 64),
		Sources: []domain.LinuxForwardBlock{{SubjectID: "client", Interface: "eth2", Source: netip.MustParsePrefix("10.64.10.11/32")}}}
	intent, err := compiler.AnalyzeIntentSnapshot(scope.TenantID, snapshot(domain.SnapshotIntent, content))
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
	capabilities := compiler.OpenWrtPolicyCapabilities{SchemaVersion: compiler.OpenWrtPolicyCapabilitiesSchema, Model: model,
		Preparation: domain.OpenWrtPolicyPreparation{SchemaVersion: "switchyard.openwrt-policy-preparation.v2", OriginalDefinitions: original,
			PriorForwardDigest: strings.Repeat("c", 64), PriorClassifierDigest: strings.Repeat("d", 64),
			Expected: domain.OpenWrtForwardBlockPrior{L3Device: "eth2", NetworkDigest: strings.Repeat("e", 64),
				FirewallDigest: strings.Repeat("f", 64), DefinitionsDigest: digestBytes(original), JumpDigest: strings.Repeat("1", 64), ActiveChainDigest: model.ForwardingBaseDigest},
			ClassifierJumpDigest: strings.Repeat("2", 64), ClassifierDigest: model.ClassifierBaseDigest, RoutingDigest: strings.Repeat("3", 64),
			CandidateDefinitionsDigest: digestBytes(fragment), CandidateFW4Digest: strings.Repeat("4", 64),
			Candidate: domain.OpenWrtPolicyCandidate{NamespaceDevice: 4, NamespaceInode: 4026531840, Program: program, Paths: []domain.OpenWrtPolicyRouteLease{}}}}
	fence := authorize(1)
	inputs := domain.CompilationInputs{TenantID: scope.TenantID, ResourceID: resource, Generation: 1,
		Inventory:    snapshot(domain.SnapshotInventory, []byte(`{"schemaVersion":"switchyard.compile-inventory.v1","complete":true,"ingress":[{"tenantId":"tenant","subjectId":"client","nodeId":"router","namespaceId":"root","interface":"eth2","sources":["10.64.10.11/32"]}]}`)),
		Capabilities: snapshot(domain.SnapshotCapabilities, encode(capabilities)),
		Sources:      snapshot(domain.SnapshotSources, []byte(`{"schemaVersion":"switchyard.compile-rule-sources.v1","tenantId":"tenant","sources":[]}`))}
	if err := f.store.RegisterCompilationInputs(f.ctx, encode(inputs)); err != nil {
		t.Fatal(err)
	}
	commit := controller.AtomicCommit{TenantID: scope.TenantID, ResourceID: resource, ActorID: actor, Content: content, AuthorizationFence: fence}
	automated := func() PolicyPreparationView {
		t.Helper()
		view, err := f.store.StartAutomatedPolicyPreparation(f.ctx, commit, operation)
		if err != nil {
			t.Fatal(err)
		}
		return view
	}
	fail := func() {
		t.Helper()
		job, err := f.store.PollPolicyPreparation(f.ctx, scope, resource)
		if err != nil || job == nil {
			t.Fatalf("poll: %+v %v", job, err)
		}
		proof, err := domain.SignPolicyPreparationResult(*job, nil, "native-preflight-failed", f.signing)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.store.ReportPolicyPreparation(f.ctx, proof); err != nil {
			t.Fatal(err)
		}
	}
	jobs := func() int64 {
		t.Helper()
		prefix := policyPreparationPrefix(keysFor(f.root, commit, 0, ""))
		var total int64
		for _, part := range []string{"jobs/", "results/"} {
			reply, err := f.primary.Get(f.ctx, prefix+part, clientv3.WithPrefix(), clientv3.WithCountOnly())
			if err != nil {
				t.Fatal(err)
			}
			total += reply.Count
		}
		return total
	}

	first := automated()
	if again := automated(); again.JobID != first.JobID || again.State != "pending" {
		t.Fatalf("pending job was not reused: %+v", again)
	}
	fail()
	interactive, err := f.store.StartPolicyPreparation(f.ctx, commit, operation)
	if err != nil || interactive.JobID != first.JobID || interactive.State != "failed" {
		t.Fatalf("interactive operation ID changed its job: %+v %v", interactive, err)
	}
	second := automated()
	if second.JobID == first.JobID || second.State != "pending" {
		t.Fatalf("failed job was not replaced: %+v", second)
	}
	fail()
	third := automated()
	if third.JobID == second.JobID || third.State != "pending" || jobs() != 1 {
		t.Fatalf("repeated failures accumulate records: %+v %d", third, jobs())
	}
	commit.AuthorizationFence = authorize(2)
	fourth := automated()
	if fourth.JobID == third.JobID || fourth.State != "pending" || jobs() != 1 {
		t.Fatalf("expired job was not replaced: %+v %d", fourth, jobs())
	}
	// Changed inputs expire a job that has no result and a running lease.
	inputs.Generation = 2
	if err := f.store.RegisterCompilationInputs(f.ctx, encode(inputs)); err != nil {
		t.Fatal(err)
	}
	fifth := automated()
	if fifth.JobID == fourth.JobID || fifth.State != "pending" || jobs() != 1 {
		t.Fatalf("job with outdated inputs was not replaced: %+v %d", fifth, jobs())
	}
}
