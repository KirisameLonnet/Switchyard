//go:build switchyard_isolated_test && linux

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func routedServeMode(mode string) bool {
	return mode == "serve-routed-release" || mode == "serve-routed-authority" || wireGuardServeMode(mode) || routedNativeServeMode(mode)
}

func routedNativeServeMode(mode string) bool {
	return mode == "serve-routed-prepare" || routedMultiServeMode(mode) || routedWriterServeMode(mode)
}

func routedMultiServeMode(mode string) bool {
	return mode == "serve-routed-work" || mode == "serve-routed-deps" || routedScheduleServeMode(mode)
}

func routedScheduleServeMode(mode string) bool {
	return mode == "serve-routed-schedule" || mode == "serve-routed-drift" || mode == "serve-routed-conflict" ||
		mode == "serve-routed-late-receipt" || routedDependencyHoldServeMode(mode)
}

func routedDependencyHoldServeMode(mode string) bool {
	return mode == "serve-routed-hold" || mode == "serve-routed-held-upgrade" || mode == "serve-routed-held-restore-upgrade"
}

func routedWriterServeMode(mode string) bool {
	return mode == "serve-routed-apply" || mode == "serve-routed-upgrade" || mode == "serve-routed-watch" || mode == "serve-routed-import" || routedClassServeMode(mode)
}

func routedClassServeMode(mode string) bool {
	return mode == "serve-routed-transport" || mode == "serve-routed-nat" || routedAddressRangeServeMode(mode)
}

func routedAddressRangeServeMode(mode string) bool {
	return mode == "serve-routed-range" || mode == "serve-routed-choice" || routedSourceRangeServeMode(mode)
}

func routedSourceRangeServeMode(mode string) bool {
	return mode == "serve-routed-source" || mode == "serve-routed-source-upgrade"
}

func serveTestRoutedRelease(t *testing.T, ctx context.Context, dir string, config serveConfig,
	store, authority *clientv3.Client, first, second *http.Client, mode string, serverPEM []byte, machines serveTestMachineCertificates,
	scheduling routedSchedulingReplicas,
) {
	t.Helper()
	const tenant, resource = "tenant-a", "policy"
	load := func(name string) []byte {
		t.Helper()
		content, err := os.ReadFile("/tmp/route-" + name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		return content
	}
	snapshot := func(kind domain.SnapshotKind, name string) domain.Snapshot {
		content := load(name)
		return domain.Snapshot{Kind: kind, Version: "fixture-v1", Digest: serveTestDigest(content), Content: content}
	}
	inputs := domain.CompilationInputs{TenantID: tenant, ResourceID: resource, Generation: 1,
		Inventory: snapshot(domain.SnapshotInventory, "inventory"), Capabilities: snapshot(domain.SnapshotCapabilities, "capabilities"),
		Sources: snapshot(domain.SnapshotSources, "sources")}
	var unproven map[string]any
	if err := json.Unmarshal(inputs.Inventory.Content, &unproven); err != nil {
		t.Fatal(err)
	}
	witnesses := unproven["witnesses"].([]any)
	path := witnesses[1].(map[string]any)["path"].(map[string]any)
	path["returnHops"] = []any{}
	invalid := inputs
	invalid.Inventory.Content = []byte(testJSON(t, unproven))
	invalid.Inventory.Digest = serveTestDigest(invalid.Inventory.Content)
	operator := filepath.Join(dir, "routed-operator.json")
	sourceFile := filepath.Join(dir, "missing-return-inputs.json")
	writeServeTestJSON(t, operator, blockAuthorityConfig{Intent: config.ETCD, Recovery: config.Recovery})
	writeServeTestJSON(t, sourceFile, invalid)
	if err := exec.CommandContext(ctx, "/tmp/switchyard", "register-compilation-inputs", "--config", operator, "--inputs", sourceFile).Run(); err == nil {
		t.Fatal("official registration accepted an IPv6 path lacking its return observation")
	}
	if mode == "serve-routed-nat" {
		verifyRoutedSNATRejections(t, ctx, dir, operator, inputs)
	}
	if routedSourceRangeServeMode(mode) {
		var overlaps map[string]any
		if json.Unmarshal(inputs.Inventory.Content, &overlaps) != nil {
			t.Fatal("could not read the source prefix fixtures")
		}
		overlaps["ingress"].([]any)[1].(map[string]any)["sources"] = []string{"192.0.2.43/32"}
		invalid.Inventory.Content = []byte(testJSON(t, overlaps))
		invalid.Inventory.Digest = serveTestDigest(invalid.Inventory.Content)
		writeServeTestJSON(t, sourceFile, invalid)
		out, err := exec.CommandContext(ctx, "/tmp/switchyard", "register-compilation-inputs", "--config", operator, "--inputs", sourceFile).CombinedOutput()
		if err == nil || !bytes.Contains(out, []byte("ambiguous-identity")) {
			t.Fatalf("official registration did not reject overlapping source ownership: %v %s", err, out)
		}
		t.Log("official registration refused the other tenant's nested source on the same physical ingress")
	}
	policy := load("intent")
	policyFile, sourcesFile := "/tmp/route-intent.json", "/tmp/route-sources.json"
	if mode == "serve-routed-import" {
		fixture := prepareRoutedIPSource(t, ctx, dir, config, store, inputs, policy)
		inputs, policy, policyFile, sourcesFile = fixture.inputs, fixture.policy, fixture.policyFile, fixture.sourcesFile
	} else {
		registerServeCompilationInputs(t, ctx, dir, config, inputs)
	}
	previewResponse := func(client *http.Client, tenant string, candidate []byte, expected int) []byte {
		t.Helper()
		request := map[string]any{"tenantId": tenant, "resourceId": resource, "createIfAbsent": true, "candidate": candidate}
		code, body := serveTestRequest(t, ctx, client, http.MethodPost, "/v1/intent:preview", []byte(testJSON(t, request)), true)
		if code != expected {
			t.Fatalf("official routed preview wanted %d, got %d", expected, code)
		}
		if code == http.StatusForbidden && bytes.Contains(body, []byte("compileCode")) {
			t.Fatal("denied routed preview returned a compilation diagnostic")
		}
		return body
	}
	preview := func(client *http.Client, tenant string, candidate []byte, expected int) string {
		t.Helper()
		body := previewResponse(client, tenant, candidate, expected)
		var result v1.PreviewIntentResponse
		if expected == http.StatusOK && (protojson.Unmarshal(body, &result) != nil || len(result.PlanHash) != 64 ||
			result.CandidateDigest != serveTestDigest(candidate) || result.TenantId != tenant || result.ResourceId != resource) {
			t.Fatal("the routed response did not bind exact bytes and scope")
		}
		return result.PlanHash
	}
	preview(first, "tenant-b", bytes.ReplaceAll(policy, []byte("tenant-a"), []byte("tenant-b")), http.StatusForbidden)
	unknownDestination := bytes.ReplaceAll(policy, []byte("203.0.113.80"), []byte("203.0.113.81"))
	if wireGuardRangeMode(mode) {
		unknownDestination = bytes.Replace(policy, []byte(`"203.0.113.80/30"`), []byte(`"203.0.113.80/29"`), 1)
	}
	if routedAddressRangeServeMode(mode) {
		unknownDestination = bytes.Replace(policy, []byte(`"203.0.113.80/29"`), []byte(`"203.0.113.80/28"`), 1)
	}
	if bytes.Equal(unknownDestination, policy) {
		t.Fatal("failed to construct a destination outside the frozen observations")
	}
	rejected := previewResponse(first, tenant, unknownDestination, http.StatusPreconditionFailed)
	if mode == "serve-routed-import" {
		assertCompileDiagnostic(t, rejected, "invalid-intent", "intent", "")
		assertCompileDiagnostic(t, previewResponse(first, tenant, equivalentUnpinnedIPSource(t, policy), http.StatusPreconditionFailed),
			"invalid-intent", "intent", "")
		t.Log("official preview refused a semantically equivalent substituted group instead of accepting it as the frozen rule-source version")
	} else {
		node := "router"
		if wireGuardServeMode(mode) {
			node = "wg-node"
		}
		assertCompileDiagnostic(t, rejected, "unreachable-path", "inventory.witnesses", node)
	}
	if mode == "serve-routed-choice" {
		unknown := bytes.Replace(policy, []byte(`"backup-exit"`), []byte(`"unknown-backup"`), 1)
		if bytes.Equal(unknown, policy) {
			t.Fatal("could not construct a missing backup decision")
		}
		preview(first, tenant, unknown, http.StatusPreconditionFailed)
		t.Log("the official compiler rejected an unknown backup even with a proven primary")
	}
	if mode == wireGuardChoiceServeMode {
		unknown := bytes.Replace(policy, []byte(`"standby"`), []byte(`"unknown-standby"`), 1)
		if bytes.Equal(unknown, policy) {
			t.Fatal("could not construct an undeclared WireGuard standby")
		}
		assertCompileDiagnostic(t, previewResponse(first, tenant, unknown, http.StatusPreconditionFailed), "unknown-egress", "intent.rules.udp-route", "")
	}
	if routedAddressRangeServeMode(mode) {
		var short map[string]any
		if json.Unmarshal(inputs.Inventory.Content, &short) != nil {
			t.Fatal("cannot read destination interval fixture")
		}
		path := short["witnesses"].([]any)[0].(map[string]any)
		row := path["regions"].(map[string]any)["return"].([]any)[0].(map[string]any)
		packets := row["packets"].(map[string]any)
		if routedSourceRangeServeMode(mode) {
			packets["destination"].(map[string]any)["last"] = "192.0.2.46"
			wider := bytes.Replace(policy, []byte(`"192.0.2.40/29"`), []byte(`"192.0.2.32/27"`), 1)
			if bytes.Equal(wider, policy) {
				t.Fatal("failed to construct a source prefix outside the frozen route coverage")
			}
			preview(first, tenant, wider, http.StatusPreconditionFailed)
		} else {
			packets["source"].(map[string]any)["last"] = "203.0.113.86"
		}
		fixture := t.TempDir()
		shortFile := filepath.Join(fixture, "ranged-return-hole.json")
		writeServeTestJSON(t, shortFile, short)
		offline := exec.CommandContext(ctx, "/tmp/switchyard", "compile", "--tenant", tenant, "--compiler-version", "isolated",
			"--intent", "/tmp/route-intent.json", "--intent-version", "v1", "--inventory", shortFile, "--inventory-version", "v1",
			"--capabilities", "/tmp/route-capabilities.json", "--capabilities-version", "v1", "--rule-sources", "/tmp/route-sources.json", "--rule-sources-version", "v1")
		if output, err := offline.CombinedOutput(); err == nil || !bytes.Contains(output, []byte("unreachable-path")) {
			t.Fatalf("offline compile failed to reject uncovered remote sources in the return class: %v %s", err, output)
		}
		t.Log("the official compiler rejected widened prefixes and a missing address in the declared return coverage")
	}
	if mode == "serve-routed-transport" {
		hole := bytes.Replace(policy, []byte(`"last": 446`), []byte(`"last": 447`), 1)
		if bytes.Equal(hole, policy) {
			t.Fatal("failed to construct a transport class outside the frozen coverage")
		}
		preview(first, tenant, hole, http.StatusPreconditionFailed)
		unverified := bytes.ReplaceAll(policy, []byte(`          6`), []byte(`          132`))
		if bytes.Equal(unverified, policy) {
			t.Fatal("failed to construct a transport rule with a different protocol")
		}
		preview(first, tenant, unverified, http.StatusPreconditionFailed)
		t.Log("the official compiler rejected one unobserved destination port within an otherwise valid exact host route")
	}
	previousHash := preview(first, tenant, policy, http.StatusOK)
	if previousHash != preview(second, tenant, policy, http.StatusOK) {
		t.Fatal("publisher replicas disagreed with identical routed snapshots")
	}
	inputs.Generation = 2
	registerServeCompilationInputs(t, ctx, dir, config, inputs)
	authorizedHash := preview(second, tenant, policy, http.StatusOK)
	if authorizedHash == previousHash {
		t.Fatal("the routed hash did not bind the immutable observation generation")
	}
	submit := func(client *http.Client, hash string, expected int) *v1.SubmitIntentResponse {
		t.Helper()
		request := map[string]any{"tenantId": tenant, "resourceId": resource, "createIfAbsent": true, "intentJson": policy,
			"requestId": "routed-first", "idempotencyKey": "routed-first", "planHash": hash}
		code, body := serveTestRequest(t, ctx, client, http.MethodPost, "/v1/intent:submit", []byte(testJSON(t, request)), true)
		if code != expected {
			t.Fatalf("official routed submit wanted %d, got %d", expected, code)
		}
		var result v1.SubmitIntentResponse
		if code == http.StatusOK && (protojson.Unmarshal(body, &result) != nil || result.Revision != 1 || result.WorkId == "") {
			t.Fatal("official routed submit omitted the version or durable work")
		}
		return &result
	}
	submit(first, strings.Repeat("a", 64), http.StatusConflict)
	submit(first, previousHash, http.StatusConflict)
	scope := config.ETCD.Root + "/tenants/" + base64.RawURLEncoding.EncodeToString([]byte(tenant))
	base := scope + "/resources/" + base64.RawURLEncoding.EncodeToString([]byte(resource))
	current := base + "/current"
	before, err := store.Txn(ctx).Then(clientv3.OpGet(current), clientv3.OpGet(base+"/identity"),
		clientv3.OpGet(base+"/versions/", clientv3.WithPrefix(), clientv3.WithLimit(1))).Commit()
	if err != nil || len(before.Responses) != 3 {
		t.Fatal("could not verify the actual resource after a rejected PlanHash")
	}
	for _, reply := range before.Responses {
		if len(reply.GetResponseRange().Kvs) != 0 {
			t.Fatal("a different plan hash modified the resource")
		}
	}
	release := submit(second, authorizedHash, http.StatusOK)
	if again := submit(first, authorizedHash, http.StatusOK); again.WorkId != release.WorkId {
		t.Fatal("the other replica repeated the routed commit")
	}
	readPath := "/v1/current-intent?tenantId=" + tenant + "&resourceId=" + resource
	code, body := serveTestRequest(t, ctx, first, http.MethodGet, readPath, nil, false)
	var intent v1.GetCurrentIntentResponse
	if code != http.StatusOK || protojson.Unmarshal(body, &intent) != nil || intent.Revision != 1 || !bytes.Equal(intent.IntentJson, policy) {
		t.Fatal("official current intent did not return the exact routed policy")
	}

	workPath := "/v1/commit-work?tenantId=" + tenant + "&resourceId=" + resource + "&workId=" + release.WorkId
	code, body = serveTestRequest(t, ctx, first, http.MethodGet, workPath, nil, false)
	var work v1.GetCommitWorkResponse
	if code != http.StatusOK || protojson.Unmarshal(body, &work) != nil || work.WorkId != release.WorkId ||
		work.Revision != 1 || work.PlanHash != authorizedHash || len(work.ArtifactDigest) != 64 {
		t.Fatal("official work could not verify the exact routed publication")
	}
	if code, _ := serveTestRequest(t, ctx, first, http.MethodGet,
		strings.Replace(workPath, tenant, "tenant-b", 1), nil, false); code != http.StatusForbidden {
		t.Fatalf("another tenant obtained the routed work: %d", code)
	}
	workKey := scope + "/work/" + base64.RawURLEncoding.EncodeToString([]byte(work.WorkId))
	result, err := store.Txn(ctx).Then(clientv3.OpGet(current), clientv3.OpGet(workKey), clientv3.OpGet(workKey+"-release")).Commit()
	if err != nil || len(result.Responses) != 3 {
		t.Fatal("could not read the real transaction records for the routed publication")
	}
	revision := int64(0)
	for _, reply := range result.Responses {
		kvs := reply.GetResponseRange().Kvs
		if len(kvs) != 1 || kvs[0].CreateRevision == 0 || revision != 0 && revision != kvs[0].CreateRevision {
			t.Fatal("the routed intent, work and artifact were not written in the same transaction")
		}
		revision = kvs[0].CreateRevision
	}
	var record struct {
		Artifact []byte
		PlanHash string `json:"plan_hash"`
	}
	var plan compiler.LinuxHostCompilation
	wantScopes := 1
	wantRoutes, wantSchema := 2, compiler.LinuxHostPlanSchema
	wantCompiler := "switchyard.linux-host.release.v1"
	if routedMultiServeMode(mode) {
		wantScopes = 2
	}
	if mode == "serve-routed-transport" {
		wantRoutes, wantSchema = 4, compiler.LinuxTransportPlanSchema
		wantCompiler = "switchyard.linux-host.release.v2"
	}
	if mode == "serve-routed-range" {
		wantSchema = compiler.LinuxDestinationRangePlanSchema
		wantCompiler = "switchyard.linux-host.release.v3"
	}
	if routedSourceRangeServeMode(mode) {
		wantSchema = compiler.LinuxSourceRangePlanSchema
		wantCompiler = "switchyard.linux-host.release.v4"
	}
	if mode == "serve-routed-choice" {
		wantSchema = compiler.LinuxEgressChoicePlanSchema
		wantCompiler = "switchyard.linux-host.release.v5"
	}
	if mode == "serve-routed-nat" {
		wantSchema = compiler.LinuxExistingNATPlanSchema
		wantCompiler = compiler.LinuxExistingNATReleaseCompiler
	}
	if wireGuardServeMode(mode) {
		wantSchema = compiler.LinuxWireGuardPlanSchema
		wantCompiler = compiler.LinuxWireGuardReleaseCompiler
	}
	if wireGuardRangeMode(mode) {
		wantSchema = compiler.LinuxWireGuardRangePlanSchema
		wantCompiler = compiler.LinuxWireGuardRangeReleaseCompiler
	}
	if err := json.Unmarshal(result.Responses[2].GetResponseRange().Kvs[0].Value, &record); err != nil ||
		record.PlanHash != authorizedHash || serveTestDigest(record.Artifact) != work.ArtifactDigest ||
		json.Unmarshal(record.Artifact, &plan) != nil || plan.PlanHash != authorizedHash || plan.SchemaVersion != wantSchema ||
		plan.Inputs.CompilerVersion != wantCompiler || len(plan.NativePlans) != wantScopes ||
		len(plan.NativePlans[0].Program.Routes) != wantRoutes || len(plan.NativePlans[0].Paths) != wantRoutes {
		t.Fatal("durable routed output did not contain both exact paths and the verified artifact")
	}
	routes := plan.NativePlans[0].Program.Routes
	if wireGuardServeMode(mode) {
		for _, route := range routes {
			if route.Gateway.IsValid() || route.WireGuard == nil || route.NativeNextHop() != route.Destination || !route.WireGuard.Valid() {
				t.Fatal("the official release did not preserve the reciprocal native WireGuard binding")
			}
			if wireGuardRangeMode(mode) && (!route.SourceLast.IsValid() || !route.WireGuardPrefix.IsValid() || !route.UsesDynamicNextHop()) {
				t.Fatal("the official release did not preserve the source range and dynamic next-hop guard")
			}
		}
	}
	if mode == "serve-routed-nat" {
		snat := plan.NativePlans[0].ExistingSNAT
		if len(snat) != 1 || snat[0].RouteIndex != 0 || snat[0].NodeID != "egress-host" || snat[0].LeaseID != "nat-existing-lease" ||
			snat[0].Translated.String() != "198.19.0.1" || routes[0].Source.String() != "192.0.2.2" {
			t.Fatal("the release lost the existing translation or classified the downstream address at ingress")
		}
	}
	if !routes[0].Source.Is4() || !routes[0].Destination.Is4() || !routes[len(routes)-1].Source.Is6() || !routes[len(routes)-1].Destination.Is6() {
		t.Fatal("durable routed output did not contain both address families")
	}
	if routedAddressRangeServeMode(mode) && (routes[0].DestinationLast.String() != "203.0.113.87" || routes[1].DestinationLast.String() != "2001:db8:80::f") {
		t.Fatal("durable routed output did not contain both inclusive destination intervals")
	}
	if routedSourceRangeServeMode(mode) && (routes[0].SourceLast.String() != "192.0.2.47" || routes[1].SourceLast.String() != "2001:db8:1::2f") {
		t.Fatal("durable routed output did not contain both inclusive source intervals")
	}
	if mode == "serve-routed-choice" && (routes[0].EgressID != "chosen-exit" || routes[1].EgressID != "chosen-exit" ||
		len(plan.NativePlans[0].EgressAvailability) != 4 || len(plan.NativePlans[0].Program.UnavailableEgresses) != 0) {
		t.Fatal("the published plan did not choose the first proven egress in both families")
	}
	intentVersion := "resource-" + serveTestDigest([]byte(resource)) + ".1.2"
	compileArgs := []string{"compile", "--tenant", tenant, "--compiler-version", wantCompiler,
		"--intent", policyFile, "--intent-version", intentVersion,
		"--inventory", "/tmp/route-inventory.json", "--inventory-version", "fixture-v1",
		"--capabilities", "/tmp/route-capabilities.json", "--capabilities-version", "fixture-v1",
		"--rule-sources", sourcesFile, "--rule-sources-version", inputs.Sources.Version}
	assertOfflineRelease(t, ctx, compileArgs, record.Artifact)
	if mode == "serve-routed-import" {
		verifyImportedRoutedExplanation(t, ctx, dir, record.Artifact, authorizedHash)
	}
	permitFile := filepath.Join(dir, "routed-as-initial-block.json")
	writeServeTestJSON(t, permitFile, domain.InitialBlockPermit{
		TenantID: tenant, NodeID: "router", NamespaceID: "test-router", LeaseID: "guarded", OperationID: "routed-as-block",
		Epoch: config.Recovery.Epoch, ExpiresAt: time.Now().Add(time.Minute).UTC().Format(time.RFC3339),
		PlanHash: authorizedHash, ReleaseResourceID: resource, ReleaseWorkID: work.WorkId, TargetRevision: 1, ArtifactDigest: work.ArtifactDigest,
	})
	out, err := exec.CommandContext(ctx, "/tmp/switchyard", "authorize-block", "--config", operator, "--permit", permitFile).CombinedOutput()
	if err == nil || !bytes.Contains(out, []byte(etcd.ErrBlockRelease.Error())) {
		t.Fatal("initial-block authority accepted an official routed artifact")
	}
	t.Log("two official replicas previewed and atomically published the same dual-stack routed artifact, refused missing return evidence, foreign work and stale or different PlanHash, and kept the routed artifact outside the initial block permit")
	if routedScheduleServeMode(mode) {
		serveTestRoutedSchedule(t, ctx, dir, config, store, authority, first, second, &work, plan.NativePlans, serverPEM, machines, scheduling, inputs, policy, mode)
		return
	}
	if mode == "serve-routed-deps" {
		serveTestRoutedDependencies(t, ctx, dir, config, store, authority, second, &work, plan)
		return
	}
	if mode == "serve-routed-work" {
		serveTestRoutedWork(t, ctx, dir, config, store, authority, first, second, &work, serverPEM, machines, inputs, policy)
		return
	}
	if mode == "serve-routed-watch" {
		serveTestRoutedWatch(t, ctx, dir, config, store, authority, first, &work, plan.NativePlans[0], serverPEM, machines.authorized)
		return
	}
	if mode != "serve-routed-release" {
		serveTestRoutedAssignment(t, ctx, dir, config, store, authority, first, second, inputs, policy, &work, mode)
	}
}
