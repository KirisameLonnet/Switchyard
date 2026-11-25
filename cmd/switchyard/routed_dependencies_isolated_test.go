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
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func serveTestRoutedDependencies(t *testing.T, ctx context.Context, dir string, config serveConfig, intent, authority *clientv3.Client,
	browser *http.Client, work *v1.GetCommitWorkResponse, plan compiler.LinuxHostCompilation,
) {
	t.Helper()
	if len(plan.NativePlans) != 2 || len(plan.NativePlans[0].PrerequisiteScopes) != 1 ||
		plan.NativePlans[0].PrerequisiteScopes[0] != (compiler.LinuxHostScope{NodeID: "router-foreign", NamespaceID: "test-router-second"}) ||
		len(plan.NativePlans[1].PrerequisiteScopes) != 0 {
		t.Fatal("the released native graph did not bind the serial topology")
	}
	assertRoutedDependencyCycleRejected(t, ctx, dir, work, plan)
	encode := func(id string) string { return base64.RawURLEncoding.EncodeToString([]byte(id)) }
	scope := config.ETCD.Root + "/tenants/" + encode(work.TenantId)
	current := scope + "/resources/" + encode(work.ResourceId) + "/current"
	common := []string{config.ETCD.Root + "/authority/writer-head", current, current + "-compilation-inputs-generation"}
	permit := func(node, namespace, operation string) domain.RoutedPlanPermit {
		return domain.RoutedPlanPermit{
			TenantID: work.TenantId, NodeID: node, NamespaceID: namespace, OperationID: operation,
			AuthorityEpoch: config.Recovery.Epoch, AuthorityGeneration: 1, NodeFence: 1,
			ReleaseResourceID: work.ResourceId, ReleaseWorkID: work.WorkId, TargetRevision: work.Revision,
			InputGeneration: 2, PlanHash: work.PlanHash, ArtifactDigest: work.ArtifactDigest,
			ExpiresAt: time.Now().Add(time.Minute).UTC().Format(time.RFC3339),
			Leases:    domain.RoutedPlanLeases{Prerouting: "classified", Forwarding: "guarded", Egresses: []string{"routed-v4", "routed-v6"}},
		}
	}
	upstream := permit("router", "test-router", "deps-upstream-old")
	downstream := permit("router-foreign", "test-router-second", "deps-downstream-old")
	renew := func(p domain.RoutedPlanPermit, next string) domain.RoutedPlanPermit {
		p.NodeFence++
		p.OperationID = next
		p.ExpiresAt = time.Now().Add(time.Minute).UTC().Format(time.RFC3339)
		return p
	}
	nextUpstream, nextDownstream := renew(upstream, "deps-upstream-new"), renew(downstream, "deps-downstream-new")
	keys := func(p, next domain.RoutedPlanPermit) []string {
		k := append([]string{}, common...)
		return append(k, scope+"/nodes/"+encode(p.NodeID)+"/namespaces/"+encode(p.NamespaceID)+"/routed-current",
			scope+"/routed-operations/"+encode(p.OperationID), scope+"/routed-operations/"+encode(next.OperationID))
	}
	gate := scope + "/nodes/" + encode(downstream.NodeID) + "/namespaces/" + encode(downstream.NamespaceID) + "/routed-ready"
	serveTestNodeACL(t, ctx, intent, "intent", append(keys(upstream, nextUpstream), gate)...)
	addServeTestRoutedNodeReader(t, ctx, intent, "intent", keys(downstream, nextDownstream)...)
	headKeys := []string{config.Recovery.HeadKey, config.Recovery.HeadKey + "/epochs/" + encode(config.Recovery.Epoch)}
	serveTestNodeACL(t, ctx, authority, "recovery", headKeys...)
	addServeTestRoutedNodeReader(t, ctx, authority, "recovery", headKeys...)

	writer := blockAuthorityConfig{Intent: config.ETCD, Recovery: config.Recovery}
	operator := filepath.Join(dir, "routed-deps-operator.json")
	writeServeTestJSON(t, operator, writer)
	permitFile, readerFile := filepath.Join(dir, "routed-deps-permit.json"), filepath.Join(dir, "routed-deps-node.json")
	issue := func(p domain.RoutedPlanPermit, accepted bool) {
		t.Helper()
		writeServeTestJSON(t, permitFile, p)
		raw, err := exec.CommandContext(ctx, "/tmp/switchyard", "authorize-routed", "--config", operator, "--permit", permitFile).CombinedOutput()
		if (err == nil) != accepted || !accepted && !bytes.Contains(raw, []byte(etcd.ErrRoutedDependency.Error())) {
			t.Fatalf("route dependency issuance wanted success %t: %v %s", accepted, err, raw)
		}
	}
	reader := func(p domain.RoutedPlanPermit, second bool) nodeRoutedPlanConfig {
		name := "node"
		if second {
			name = "node-second"
		}
		r := nodeRoutedPlanConfig{Authority: writer, Request: etcd.RoutedPlanRequest{TenantID: p.TenantID, NodeID: p.NodeID,
			NamespaceID: p.NamespaceID, OperationID: p.OperationID, NodeFence: p.NodeFence, Leases: p.Leases}}
		r.Authority.Intent.CertFile = filepath.Join(dir, "intent-"+name+".pem")
		r.Authority.Intent.KeyFile = filepath.Join(dir, "intent-"+name+"-key.pem")
		r.Authority.Recovery.ETCD.CertFile = filepath.Join(dir, "recovery-"+name+".pem")
		r.Authority.Recovery.ETCD.KeyFile = filepath.Join(dir, "recovery-"+name+"-key.pem")
		return r
	}
	read := func(r nodeRoutedPlanConfig, accepted bool) etcd.RoutedAssignment {
		t.Helper()
		writeServeTestJSON(t, readerFile, r)
		raw, err := exec.CommandContext(ctx, "/tmp/switchyard", "node-routed-plan", "--config", readerFile).CombinedOutput()
		var assignment etcd.RoutedAssignment
		if (err == nil) != accepted || accepted && (json.Unmarshal(raw, &assignment) != nil ||
			assignment.Permit.OperationID != r.Request.OperationID) {
			t.Fatalf("scope read wanted success %t: %v %s", accepted, err, raw)
		}
		return assignment
	}
	stage := func(p domain.RoutedPlanPermit, fixture string, second bool) {
		t.Helper()
		c := reader(p, second)
		a := read(c, true)
		scopePath := "/tmp/routed-native-scope.json"
		if second {
			scopePath = "/tmp/routed-second-scope.json"
			c.Authority.Intent.Endpoints = []string{secondRouterEndpoint(config.ETCD.Endpoints[0])}
			c.Authority.Recovery.ETCD.Endpoints = []string{secondRouterEndpoint(config.Recovery.ETCD.Endpoints[0])}
		}
		writeServeRoutedNodeConfig(t, c, a, "/tmp/"+fixture, scopePath, false)
	}
	accept := func(name string, p domain.RoutedPlanPermit) domain.SignedRoutedInstallation {
		t.Helper()
		waitRoutedPreflight(t, ctx, name)
		var receipt domain.SignedRoutedInstallation
		if readAuthorizeInput("/tmp/"+name+".json", &receipt, 16<<10) != nil || receipt.Installation.Permit.OperationID != p.OperationID ||
			receipt.Installation.Permit.NodeFence != p.NodeFence {
			t.Fatal("missing native signed dependency fixture receipt")
		}
		checkRecordedRoutedReceipt(t, ctx, dir, operator, receipt, true)
		return receipt
	}
	marker := func(name string) {
		t.Helper()
		writeServeTestFile(t, "/tmp/routed-deps-"+name, []byte("ready\n"))
	}

	issue(upstream, false)
	issue(downstream, true)
	issue(upstream, false)
	stage(downstream, "switchyard-routed-dep-first-backend", true)
	marker("downstream")
	oldProof := accept("deps-backend-first", downstream)
	issue(upstream, true)
	stage(upstream, "switchyard-routed-dep-stale", false)

	issue(nextDownstream, true)
	checkRecordedRoutedReceipt(t, ctx, dir, operator, oldProof, true)
	read(reader(upstream, false), false)
	issue(nextUpstream, false)
	stage(nextDownstream, "switchyard-routed-dep-renewed-backend", true)
	marker("invalidated")
	waitRoutedPreflight(t, ctx, "deps-stale-native")
	accept("deps-backend-renewed", nextDownstream)
	read(reader(upstream, false), false)
	issue(nextUpstream, true)
	stage(nextUpstream, "switchyard-routed-dep-renewed", false)
	marker("upstream")
	waitRoutedPreflight(t, ctx, "deps-flow")
	accept("deps-upstream-final", nextUpstream)
	path := "/v1/commit-work?tenantId=" + work.TenantId + "&resourceId=" + work.ResourceId + "&workId=" + work.WorkId
	code, data := serveTestRequest(t, ctx, browser, http.MethodGet, path, nil, false)
	var result v1.GetCommitWorkResponse
	if code != http.StatusOK || protojson.Unmarshal(data, &result) != nil ||
		result.GetRoutedInstallation().GetPhase() != v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED {
		t.Fatal("the real serial path did not converge to confirmed Work")
	}
	t.Log("the real issuer and agent fenced missing or superseded dependency proofs; only a fresh signed receipt enabled a new upstream fence")
}

func assertRoutedDependencyCycleRejected(t *testing.T, ctx context.Context, dir string, work *v1.GetCommitWorkResponse, plan compiler.LinuxHostCompilation) {
	t.Helper()
	raw, err := os.ReadFile("/tmp/route-inventory.json")
	if err != nil {
		t.Fatal(err)
	}
	var inventory map[string]any
	if err := json.Unmarshal(raw, &inventory); err != nil {
		t.Fatal(err)
	}
	for _, w := range inventory["witnesses"].([]any)[2:] {
		trace := w.(map[string]any)["path"].(map[string]any)["trace"].(map[string]any)
		forward := trace["forward"].(map[string]any)["states"].([]any)
		back := trace["return"].(map[string]any)["states"].([]any)
		forward[len(forward)-1].(map[string]any)["nodeId"] = "router"
		back[0].(map[string]any)["nodeId"] = "router"
	}
	file := filepath.Join(dir, "routed-dependency-cycle.json")
	writeServeTestJSON(t, file, inventory)
	version := "resource-" + serveTestDigest([]byte(work.ResourceId)) + ".1.2"
	output, err := exec.CommandContext(ctx, "/tmp/switchyard", "compile", "--tenant", work.TenantId,
		"--compiler-version", plan.Inputs.CompilerVersion, "--intent", "/tmp/route-intent.json", "--intent-version", version,
		"--inventory", file, "--inventory-version", "fixture-v1", "--capabilities", "/tmp/route-capabilities.json", "--capabilities-version", "fixture-v1",
		"--rule-sources", "/tmp/route-sources.json", "--rule-sources-version", "fixture-v1").CombinedOutput()
	if err == nil || !bytes.Contains(output, []byte("cyclic managed node activation")) {
		t.Fatalf("managed path cycle was not rejected: %v %s", err, output)
	}
}
