//go:build switchyard_isolated_test

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/auth/commitpolicy"
	"switchyard/internal/auth/grantadmin"
	"switchyard/internal/auth/policy"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

const egressTargetServeMode = "serve-egress-target"
const egressTargetFirstGRPC = "127.0.0.1:8567"
const egressTargetSecondGRPC = "127.0.0.1:8568"

func egressServeSource(t *testing.T, tenant string) (domain.CompilationInputs, domain.InventoryEgressCandidate) {
	t.Helper()
	raw, err := os.ReadFile("/tmp/egress-target-inputs.json")
	if err != nil {
		t.Fatal(err)
	}
	var input domain.CompilationInputs
	if json.Unmarshal(raw, &input) != nil {
		t.Fatal("invalid source fixture")
	}
	load := func() []domain.InventoryEgressCandidate {
		t.Helper()
		seed := []byte(testJSON(t, map[string]any{"schemaVersion": "switchyard.intent.v1", "tenantId": input.TenantID, "defaultAction": map[string]string{"kind": "block"}, "rules": []string{}, "addressGroups": []string{}}))
		backend, err := compiler.ReleaseCompilerVersion(input.Capabilities)
		if err != nil {
			t.Fatal(err)
		}
		rows, err := compiler.InventoryEgressCatalog(input.TenantID, backend, []domain.Snapshot{{Kind: domain.SnapshotIntent, Version: "fixture", Digest: serveTestDigest(seed), Content: seed}, input.Inventory, input.Capabilities, input.Sources})
		if err != nil {
			t.Fatal(err)
		}
		return rows
	}
	var chosen domain.InventoryEgressCandidate
	for _, row := range load() {
		if row.Platform == "linux" {
			chosen = row
			break
		}
	}
	if chosen.EgressID == "" {
		t.Fatal("missing Linux source")
	}
	quote := func(value string) string { return testJSON(t, value) }
	for _, snapshot := range []*domain.Snapshot{&input.Inventory, &input.Capabilities, &input.Sources} {
		snapshot.Content = []byte(strings.NewReplacer(quote(input.TenantID), quote(tenant), quote(chosen.NodeID), quote(inventoryNativeScope.NodeID), quote(chosen.NamespaceID), quote(inventoryNativeScope.NamespaceID)).Replace(string(snapshot.Content)))
		snapshot.Digest = serveTestDigest(snapshot.Content)
	}
	input.TenantID = tenant
	for _, row := range load() {
		if row.Platform == "linux" && row.NodeID == inventoryNativeScope.NodeID && row.NamespaceID == inventoryNativeScope.NamespaceID {
			return input, row
		}
	}
	t.Fatal("mapped source disappeared")
	return input, chosen
}

func serveTestEgressTargets(t *testing.T, ctx context.Context, dir, operator string, config serveConfig, first, second *http.Client, serverPEM []byte, machines serveTestMachineCertificates, initial map[string]grantadmin.Change, actor string, key, otherKey ed25519.PrivateKey) {
	t.Helper()
	targetIDs := map[string]string{"tenant-a": "出口-α", "tenant-b": "another-egress/β"}
	inputs := map[string]domain.CompilationInputs{}
	rows := map[string]domain.InventoryEgressCandidate{}
	changes := map[string]grantadmin.Change{}
	machine := "mtls:v1:" + serveTestDigest(machines.authorized.Certificate[0])
	for _, tenant := range []string{"tenant-a", "tenant-b"} {
		input, row := egressServeSource(t, tenant)
		inputs[tenant], rows[tenant] = input, row
		resource := domain.EgressTargetResourceID(tenant, targetIDs[tenant])
		change := initial[tenant]
		change.OperationID, change.ExpectedRevision = "egress-grants", 1
		principals := []string{actor}
		if tenant == "tenant-a" {
			principals = append(principals, machine)
		}
		for _, principal := range principals {
			change.Commit = append(change.Commit, commitpolicy.Grant{Actor: principal, Resource: resource, Operation: controller.CommitIntentOperation})
			for _, operation := range []string{controller.IntentReadOperation, controller.WorkReadOperation, controller.WorkArtifactReadOperation} {
				change.Read = append(change.Read, policy.Grant{Actor: principal, Resource: resource, Operation: operation})
			}
			change.Read = append(change.Read, policy.Grant{Actor: principal, Resource: input.ResourceID, Operation: domain.AuthOperationInventoryEgressList}, policy.Grant{Actor: principal, Resource: inventoryNativeScope.NodeID, Operation: domain.AuthOperationInventoryObservationRead})
		}
		if catalogConsoleFixture() {
			change.Read = append(change.Read, policy.Grant{Actor: actor, Resource: inventoryNativeScope.NodeID, Operation: domain.AuthOperationInventoryInterfaceList})
		}
		change.Commit = append(change.Commit, commitpolicy.Grant{Actor: actor, Resource: inventoryNativeScope.NodeID, Operation: domain.AuthOperationInventoryConfirm})
		runServeTestAuthorize(t, ctx, dir, operator, change, 2)
		changes[tenant] = change
	}
	call := func(client *http.Client, path string, message proto.Message, target proto.Message, want int) []byte {
		t.Helper()
		raw, err := protojson.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		code, body := serveTestRequest(t, ctx, client, http.MethodPost, path, raw, true)
		if code != want {
			t.Fatalf("%s HTTP %d want %d: %s", path, code, want, body)
		}
		if code == 200 && target != nil && protojson.Unmarshal(body, target) != nil {
			t.Fatal("invalid egress response")
		}
		return body
	}
	get := func(client *http.Client, tenant, id string, want int) *v1.GetEgressTargetResponse {
		t.Helper()
		query := url.Values{"tenantId": {tenant}, "egressId": {id}}
		code, body := serveTestRequest(t, ctx, client, http.MethodGet, "/v1/egress-target?"+query.Encode(), nil, false)
		if code != want {
			t.Fatalf("target get HTTP %d want %d: %s", code, want, body)
		}
		if code != 200 {
			return nil
		}
		var result v1.GetEgressTargetResponse
		if protojson.Unmarshal(body, &result) != nil {
			t.Fatal("invalid egress get")
		}
		return &result
	}
	provisioner := filepath.Join(dir, "egress-input-operator.json")
	writeServeTestJSON(t, provisioner, blockAuthorityConfig{Intent: config.ETCD, Recovery: config.Recovery})
	register := func(input domain.CompilationInputs) {
		t.Helper()
		path := filepath.Join(dir, "egress-input.json")
		writeServeTestJSON(t, path, input)
		if out, err := exec.CommandContext(ctx, "/tmp/switchyard", "register-compilation-inputs", "--config", provisioner, "--inputs", path).CombinedOutput(); err != nil {
			t.Fatalf("source registration: %v %s", err, out)
		}
	}
	configs := map[string]*v1.EgressTargetConfig{}
	for _, tenant := range []string{"tenant-a", "tenant-b"} {
		get(first, tenant, targetIDs[tenant], 404)
		input, row := inputs[tenant], rows[tenant]
		register(input)
		scope := inventoryNativeScope
		scope.TenantID = tenant
		observationScope := domain.InventoryObservationScope{NodeRecoveryScope: scope, IngressPointID: "egress-point"}
		snapshot := domain.InventorySnapshot{Complete: true, NativeVersion: "fixture-linux-v1", Visibility: domain.SubjectVisibilityUnknown, Interfaces: []domain.InventoryInterface{{InterfaceID: uuid.NewString(), Identity: domain.InventoryInterfaceUncertain, NativeName: row.NativeInterface, AddressFamilies: []string{row.Family}, Link: domain.InventoryLinkUp, MTU: 1500}}}
		snapshotHash, err := snapshot.Hash()
		if err != nil {
			t.Fatal(err)
		}
		signingKey := key
		if tenant == "tenant-b" {
			signingKey = otherKey
		}
		proof, err := domain.SignInventoryObservation(domain.InventoryObservation{SchemaVersion: domain.InventoryObservationVersion, AuthorityID: config.Recovery.AuthorityID, AuthorityEpoch: config.Recovery.Epoch, AuthorityGeneration: 1, Scope: observationScope, Source: domain.InventorySource{Kind: domain.InventoryLinuxNetlink, NativeKey: "native"}, BootID: uuid.NewString(), Sequence: 1, ObservedAt: time.Now().UTC().Format(time.RFC3339Nano), SnapshotHash: snapshotHash, Snapshot: snapshot}, signingKey)
		if err != nil {
			t.Fatal(err)
		}
		certificate := machines.authorized
		if tenant == "tenant-b" {
			certificate = machines.unassigned
		}
		node := v1.NewNodeInventoryServiceClient(roleBindingMachineConnection(t, inventoryFirstGRPC, serverPEM, certificate))
		proofRaw := []byte(testJSON(t, proof))
		if _, err := node.RecordInventoryObservation(ctx, &v1.RecordInventoryObservationRequest{SignedObservation: proofRaw}); err != nil {
			t.Fatalf("signed source fixture: %v", err)
		}
		var confirmation v1.ConfirmInterfaceIdentityResponse
		call(first, "/v1/inventory/interface:confirm", &v1.ConfirmInterfaceIdentityRequest{TenantId: tenant, NodeId: scope.NodeID, NamespaceId: scope.NamespaceID, IngressPointId: observationScope.IngressPointID, SourceKind: v1.InventorySourceKind_INVENTORY_SOURCE_KIND_LINUX_NETLINK, SourceKey: "native", InterfaceId: snapshot.Interfaces[0].InterfaceID, OperationId: "egress-confirm", ObservationSha256: serveTestDigest(proofRaw)}, &confirmation, 200)
		configuration := &v1.EgressTargetConfig{SchemaVersion: domain.EgressTargetIntentVersion, Alias: "与原生名称分开的别名", Input: &v1.EgressTargetInput{ResourceId: input.ResourceID, Generation: input.Generation, Digest: serveTestDigest([]byte(testJSON(t, input)))}, Interface: &v1.EgressTargetInterface{NodeId: scope.NodeID, NamespaceId: scope.NamespaceID, IngressPointId: observationScope.IngressPointID, SourceKind: v1.InventorySourceKind_INVENTORY_SOURCE_KIND_LINUX_NETLINK, SourceKey: "native", InterfaceId: snapshot.Interfaces[0].InterfaceID}, ConfirmationRevision: 1, Targets: []*v1.EgressTargetCandidate{{CandidateId: row.EgressID, LeaseId: row.LeaseID, Family: row.Family, SubjectId: row.SubjectID}}}
		preview := &v1.PreviewEgressTargetRequest{TenantId: tenant, EgressId: targetIDs[tenant], Target: configuration, Precondition: &v1.PreviewEgressTargetRequest_CreateIfAbsent{CreateIfAbsent: true}}
		var plan v1.PreviewEgressTargetResponse
		call(first, "/v1/egress-target:preview", preview, &plan, 200)
		if plan.Effect != compiler.ConfigurationOnlyEffect || plan.FrozenProjection.NativeInterface != row.NativeInterface || plan.FrozenProjection.NativeInterface == configuration.Alias {
			t.Fatal("target projection lost native identity or gained routing effect")
		}
		var result v1.SubmitEgressTargetResponse
		request := &v1.SubmitEgressTargetRequest{TenantId: tenant, EgressId: targetIDs[tenant], Target: configuration, RequestId: "create-egress", IdempotencyKey: "create-egress", PlanHash: plan.PlanHash, Precondition: &v1.SubmitEgressTargetRequest_CreateIfAbsent{CreateIfAbsent: true}}
		call(first, "/v1/egress-target:submit", request, &result, 200)
		var replay v1.SubmitEgressTargetResponse
		request.RequestId = "retry-create-egress"
		call(second, "/v1/egress-target:submit", request, &replay, 200)
		if !proto.Equal(&result, &replay) || get(second, tenant, targetIDs[tenant], 200).Revision != 1 {
			t.Fatal("target cross-process replay diverged")
		}
		configs[tenant] = configuration
	}
	if catalogConsoleFixture() {
		waitCatalogConsole(t, ctx)
		return
	}
	get(first, "tenant-b", targetIDs["tenant-a"], 403)
	grpcClient := v1.NewEgressTargetServiceClient(roleBindingMachineConnection(t, egressTargetSecondGRPC, serverPEM, machines.authorized))
	configuration := configs["tenant-a"]
	configuration.Alias = "明确的新别名"
	grpcPlan, err := grpcClient.PreviewEgressTarget(ctx, &v1.PreviewEgressTargetRequest{TenantId: "tenant-a", EgressId: targetIDs["tenant-a"], Target: configuration, Precondition: &v1.PreviewEgressTargetRequest_ExpectedRevision{ExpectedRevision: 1}})
	if err != nil {
		t.Fatal(err)
	}
	updated, err := grpcClient.SubmitEgressTarget(ctx, &v1.SubmitEgressTargetRequest{TenantId: "tenant-a", EgressId: targetIDs["tenant-a"], Target: configuration, RequestId: "machine-egress", IdempotencyKey: "machine-egress", PlanHash: grpcPlan.PlanHash, Precondition: &v1.SubmitEgressTargetRequest_ExpectedRevision{ExpectedRevision: 1}})
	if err != nil || updated.Revision != 2 {
		t.Fatalf("mTLS target mutation: %v", err)
	}
	denied := v1.NewEgressTargetServiceClient(roleBindingMachineConnection(t, egressTargetFirstGRPC, serverPEM, machines.unassigned))
	if _, err := denied.GetEgressTarget(ctx, &v1.GetEgressTargetRequest{TenantId: "tenant-a", EgressId: targetIDs["tenant-a"]}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("ungiven target read grant: %v", err)
	}
	preview := &v1.PreviewEgressTargetRequest{TenantId: "tenant-a", EgressId: targetIDs["tenant-a"], Target: configuration, Precondition: &v1.PreviewEgressTargetRequest_ExpectedRevision{ExpectedRevision: 2}}
	var plan v1.PreviewEgressTargetResponse
	call(first, "/v1/egress-target:preview", preview, &plan, 200)
	input := inputs["tenant-a"]
	input.Generation++
	register(input)
	update := &v1.SubmitEgressTargetRequest{TenantId: "tenant-a", EgressId: targetIDs["tenant-a"], Target: configuration, RequestId: "stale-egress", IdempotencyKey: "stale-egress", PlanHash: plan.PlanHash, Precondition: &v1.SubmitEgressTargetRequest_ExpectedRevision{ExpectedRevision: 2}}
	call(second, "/v1/egress-target:submit", update, nil, 412)
	configuration.Input.Generation, configuration.Input.Digest = input.Generation, serveTestDigest([]byte(testJSON(t, input)))
	call(second, "/v1/egress-target:preview", preview, &plan, 200)
	update.PlanHash = plan.PlanHash
	type outcome struct {
		code    int
		body    []byte
		request *v1.SubmitEgressTargetRequest
		err     error
	}
	results := make(chan outcome, 2)
	for index, client := range []*http.Client{first, second} {
		candidate := proto.Clone(update).(*v1.SubmitEgressTargetRequest)
		candidate.RequestId = []string{"egress-race-a", "egress-race-b"}[index]
		candidate.IdempotencyKey = candidate.RequestId
		raw, err := protojson.Marshal(candidate)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			code, body, err := serveTestExchange(ctx, client, http.MethodPost, "/v1/egress-target:submit", raw, true)
			results <- outcome{code, body, candidate, err}
		}()
	}
	wins, conflicts := 0, 0
	var winner outcome
	for range 2 {
		result := <-results
		if result.err != nil {
			t.Fatal(result.err)
		}
		if result.code == 200 {
			wins++
			winner = result
		} else if result.code == 409 {
			conflicts++
		} else {
			t.Fatalf("target race HTTP %d: %s", result.code, result.body)
		}
	}
	if wins != 1 || conflicts != 1 {
		t.Fatalf("target race: %d wins %d conflicts", wins, conflicts)
	}
	var committed v1.SubmitEgressTargetResponse
	if protojson.Unmarshal(winner.body, &committed) != nil || committed.Revision != 3 {
		t.Fatal("invalid target race winner")
	}
	current, err := grpcClient.GetEgressTarget(ctx, &v1.GetEgressTargetRequest{TenantId: "tenant-a", EgressId: targetIDs["tenant-a"]})
	if err != nil || current.Revision != 3 {
		t.Fatalf("generated target read: %v", err)
	}
	query := url.Values{"tenantId": {"tenant-a"}, "resourceId": {committed.ResourceId}, "workId": {committed.WorkId}}
	code, body := serveTestRequest(t, ctx, second, http.MethodGet, "/v1/commit-work/artifact?"+query.Encode(), nil, false)
	var artifact v1.GetCommitWorkArtifactResponse
	if code != 200 || protojson.Unmarshal(body, &artifact) != nil {
		t.Fatalf("target artifact HTTP %d: %s", code, body)
	}
	if compiled, err := compiler.VerifyEgressTargetRelease(artifact.Artifact, "tenant-a", committed.ResourceId, artifact.PlanHash); err != nil || compiled.Reference().Digest != current.ContentDigest || compiled.Reference().Revision != 3 {
		t.Fatalf("target Work reference: %v", err)
	}
	change := changes["tenant-a"]
	change.OperationID, change.ExpectedRevision = "egress-source-revoke", 2
	filtered := []policy.Grant{}
	for _, grant := range change.Read {
		if grant.Actor != actor || grant.Operation != domain.AuthOperationInventoryEgressList {
			filtered = append(filtered, grant)
		}
	}
	change.Read = filtered
	runServeTestAuthorize(t, ctx, dir, operator, change, 3)
	var replay v1.SubmitEgressTargetResponse
	call(first, "/v1/egress-target:submit", winner.request, &replay, 200)
	if replay.WorkId != committed.WorkId {
		t.Fatal("historical target replay re-read source grants")
	}
	preview.Precondition = &v1.PreviewEgressTargetRequest_ExpectedRevision{ExpectedRevision: 3}
	call(second, "/v1/egress-target:preview", preview, nil, 403)
	get(first, "tenant-b", targetIDs["tenant-b"], 200)
	t.Log("real Ory/PostgreSQL, independent dual etcd and two serve processes: separately granted catalogue/node reads, signed source fixtures and explicit interface confirmations, both tenants, HTTP/generated mTLS target CRUD, source generation freshness, CAS, Work references, historical replay and source-read revocation; configuration only, not live gateway or native routing proof")
}
