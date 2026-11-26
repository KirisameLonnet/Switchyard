//go:build switchyard_isolated_test && linux

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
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

const pfReleaseTenant = "tenant-a"
const pfReleaseNode = "opnsense-fixture"
const pfReleaseScope = "router-scope"
const pfReleaseSubject = "managed"

type pfReleaseTraffic struct {
	family       domain.PathAddressFamily
	protocol     uint16
	lan          netip.Prefix
	uplinkBits   int
	defaultRoute netip.Prefix
}

func serveTestOPNsenseRelease(t *testing.T, ctx context.Context, dir string, config serveConfig, intent, authority *clientv3.Client, browser, peer *http.Client) {
	t.Helper()
	var observed struct {
		Fixture    string                        `json:"switchyardFixture"`
		Candidates []domain.OPNsenseRuleEvidence `json:"candidates"`
		MTU        uint32                        `json:"interfaceMtu"`
	}
	if readAuthorizeInput(pfGuestObservation, &observed, 32<<10) != nil ||
		observed.Fixture != "pf-scoped-release" || observed.MTU != 1500 || len(observed.Candidates) != 2 ||
		!observed.Candidates[0].Valid() || !observed.Candidates[1].Valid() {
		t.Fatal("an isolated signed guest's exact PF observations are required")
	}
	a, b := observed.Candidates[0], observed.Candidates[1]
	traffic := pfReleaseTraffic{domain.PathIPv4, 6, netip.MustParsePrefix("192.0.2.0/24"), 24, netip.MustParsePrefix("0.0.0.0/0")}
	source, destination := "192.0.2.42", "203.0.113.70"
	gatewayA, gatewayB := "198.51.100.14", "198.51.101.15"
	protocol := "tcp"
	if a.Rule.Family == "inet6" {
		traffic = pfReleaseTraffic{domain.PathIPv6, 17, netip.MustParsePrefix("2001:db8:100::/64"), 64, netip.MustParsePrefix("::/0")}
		source, destination = "2001:db8:100::42", "2001:db8:400::70"
		gatewayA, gatewayB = "2001:db8:201::14", "2001:db8:202::15"
		protocol = "udp"
	}
	if a.PFRulesDigest != b.PFRulesDigest || a.Rule.CurrentGateway != a.Rule.TargetGateway ||
		a.Rule.Family != b.Rule.Family || a.Rule.Protocol != protocol || a.Rule.Device != "epair0a" ||
		a.Rule.Source.String() != source || a.Rule.Destination.String() != destination ||
		a.Rule.TargetGateway.NextHop.String() != gatewayA || b.Rule.TargetGateway.NextHop.String() != gatewayB ||
		a.Rule.TargetGateway.Device != "epair1a" || b.Rule.TargetGateway.Device != "epair2a" {
		t.Fatal("observations do not belong to the measured A/B VNET path")
	}
	sourcePrefix := netip.PrefixFrom(a.Rule.Source, a.Rule.Source.BitLen())
	destinationPrefix := netip.PrefixFrom(a.Rule.Destination, a.Rule.Destination.BitLen())
	snapshot := func(kind domain.SnapshotKind, version string, value any) domain.Snapshot {
		t.Helper()
		raw := []byte(testJSON(t, value))
		return domain.Snapshot{Kind: kind, Version: version, Content: raw, Digest: serveTestDigest(raw)}
	}
	inputs := serveCompilationInputs(pfReleaseTenant, 1, "", "")
	inventory := func(witnesses ...map[string]any) map[string]any {
		return map[string]any{"schemaVersion": compiler.OPNsenseRouteInventorySchema, "complete": true,
			"ingress": []map[string]any{{"tenantId": pfReleaseTenant, "subjectId": pfReleaseSubject, "nodeId": pfReleaseNode,
				"namespaceId": pfReleaseScope, "interface": a.Rule.Device, "sources": []string{sourcePrefix.String()}}},
			"witnesses": witnesses}
	}
	witnessA := servePFPathWitness(t, "egress-a", a, observed.MTU, traffic)
	witnessB := servePFPathWitness(t, "egress-b", b, observed.MTU, traffic)
	setCapabilities := func(version string, a, b domain.OPNsenseRuleEvidence) domain.Snapshot {
		return snapshot(domain.SnapshotCapabilities, version, map[string]any{
			"schemaVersion": compiler.OPNsenseRouteCapabilitiesSchema,
			"nodes": []map[string]any{{"nodeId": pfReleaseNode, "namespaceId": pfReleaseScope, "ownerTenant": pfReleaseTenant,
				"rules": []map[string]any{{"subjectId": pfReleaseSubject, "candidates": []map[string]any{
					{"egressId": "egress-a", "evidence": a}, {"egressId": "egress-b", "evidence": b},
				}}}}},
		})
	}
	inputs.Inventory = snapshot(domain.SnapshotInventory, "pf-vnet-1", inventory(witnessA, witnessB))
	inputs.Capabilities = setCapabilities("pf-native-1", a, b)
	if opnsenseReturnStageFixture() {
		witness := witnessA
		if os.Getenv("SWITCHYARD_PF_TEST_STAGE_ACTIVATE") == "1" {
			witness = witnessB
		}
		inputs.Inventory = snapshot(domain.SnapshotInventory, "pf-vnet-1", inventory(witness))
		verifyOPNsenseGuestStagedReturn(t, ctx, dir, config, intent, authority, browser, peer, inputs, a.Rule, traffic)
		return
	}
	registerServeCompilationInputs(t, ctx, dir, config, inputs)
	candidate := func(first, last uint16, primary, alternative string) []byte {
		return []byte(testJSON(t, map[string]any{"schemaVersion": "switchyard.intent.v1", "tenantId": pfReleaseTenant,
			"defaultAction": map[string]string{"kind": "block"}, "addressGroups": []string{},
			"rules": []map[string]any{{"id": "pf-select", "order": 10,
				"match": map[string]any{"sources": []string{sourcePrefix.String()},
					"destinations": []string{destinationPrefix.String()}, "protocols": []uint16{traffic.protocol},
					"destinationPorts": []map[string]uint16{{"first": first, "last": last}}},
				"action": map[string]any{"kind": "route", "egress": primary, "alternatives": []string{alternative}}}},
		}))
	}
	preview := func(client *http.Client, tenant string, candidate []byte, revision uint64, expected int, diagnostic string) string {
		t.Helper()
		body := map[string]any{"tenantId": tenant, "resourceId": "policy", "candidate": base64.StdEncoding.EncodeToString(candidate)}
		if revision == 0 {
			body["createIfAbsent"] = true
		} else {
			body["expectedRevision"] = fmt.Sprint(revision)
		}
		code, result := serveTestRequest(t, ctx, client, http.MethodPost, "/v1/intent:preview", []byte(testJSON(t, body)), true)
		if code != expected {
			t.Fatalf("OPNsense preview returned %d instead of %d: %s", code, expected, result)
		}
		if diagnostic != "" {
			field := "capabilities.nodes.rules"
			if diagnostic == "unreachable-path" {
				field = "inventory.witnesses"
			}
			assertCompileDiagnostic(t, result, diagnostic, field, pfReleaseNode)
		}
		if code != http.StatusOK {
			return ""
		}
		var parsed v1.PreviewIntentResponse
		if protojson.Unmarshal(result, &parsed) != nil || parsed.CandidateDigest != serveTestDigest(candidate) || len(parsed.PlanHash) != 64 {
			t.Fatal("invalid authorized OPNsense preview")
		}
		return parsed.PlanHash
	}
	valid := candidate(a.Rule.DestinationPort, a.Rule.DestinationPort, "egress-b", "egress-a")
	preview(peer, "tenant-b", valid, 0, http.StatusForbidden, "")
	preview(browser, pfReleaseTenant, candidate(a.Rule.DestinationPort, a.Rule.DestinationPort+1, "egress-b", "egress-a"), 0, http.StatusPreconditionFailed, "unsupported-capability")
	preview(browser, pfReleaseTenant, []byte(`{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant-a","defaultAction":{"kind":"block"},"rules":[],"addressGroups":[]}`),
		0, http.StatusPreconditionFailed, "unsupported-capability")
	planHash := preview(browser, pfReleaseTenant, valid, 0, http.StatusOK, "")
	if planHash != preview(peer, pfReleaseTenant, valid, 0, http.StatusOK, "") {
		t.Fatal("official replicas produced different OPNsense PlanHash values")
	}
	submit := []byte(testJSON(t, map[string]any{"tenantId": pfReleaseTenant, "resourceId": "policy", "createIfAbsent": true,
		"requestId": "pf-request", "idempotencyKey": "pf-once", "intentJson": base64.StdEncoding.EncodeToString(valid), "planHash": planHash}))
	code, data := serveTestRequest(t, ctx, peer, http.MethodPost, "/v1/intent:submit", submit, true)
	var release v1.SubmitIntentResponse
	if code != http.StatusOK || protojson.Unmarshal(data, &release) != nil || release.Revision != 1 || release.WorkId == "" {
		t.Fatalf("formal OPNsense publication failed: %d (%s)", code, data)
	}
	workPath := "/v1/commit-work?tenantId=" + pfReleaseTenant + "&resourceId=policy&workId=" + release.WorkId
	code, data = serveTestRequest(t, ctx, browser, http.MethodGet, workPath, nil, false)
	if opnsenseCurrentObservationFixture() && code == http.StatusServiceUnavailable && bytes.Contains(data, []byte(`"WORK_UNAVAILABLE"`)) {
		t.Log("the initial Work query was unavailable; retrying the same read once before staging the native observation")
		code, data = serveTestRequest(t, ctx, browser, http.MethodGet, workPath, nil, false)
	}
	var work v1.GetCommitWorkResponse
	if code != http.StatusOK || protojson.Unmarshal(data, &work) != nil {
		t.Fatalf("could not read the scoped PF Work: HTTP %d (%s)", code, data)
	}
	status := work.GetRoutedInstallation()
	if status.GetPhase() != v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_AWAITING_CONFIRMATION ||
		status.GetDesiredRevision() != release.Revision || len(status.GetNodes()) != 1 ||
		status.Nodes[0].NodeId != pfReleaseNode || status.Nodes[0].NamespaceId != pfReleaseScope ||
		status.Nodes[0].ConfirmedRevision != 0 || status.Nodes[0].ObservedDigest != "" {
		t.Fatal("a known PF scope must await confirmation without claiming a native readback")
	}
	path := "/v1/commit-work/artifact?tenantId=" + pfReleaseTenant + "&resourceId=policy&workId=" + release.WorkId
	code, data = serveTestRequest(t, ctx, browser, http.MethodGet, path, nil, false)
	var artifact v1.GetCommitWorkArtifactResponse
	if code != http.StatusOK || protojson.Unmarshal(data, &artifact) != nil || artifact.PlanHash != planHash ||
		artifact.ArtifactDigest != serveTestDigest(artifact.Artifact) {
		t.Fatalf("formal OPNsense artifact download failed: %d", code)
	}
	var compiled compiler.OPNsenseRouteCompilation
	if json.Unmarshal(artifact.Artifact, &compiled) != nil || compiled.SchemaVersion != compiler.OPNsenseRoutePlanSchema ||
		len(compiled.NativePlans) != 1 || len(compiled.NativePlans[0].Routes) != 1 ||
		len(compiled.NativePlans[0].ManagedIngress) != 1 || len(compiled.Steps) != 4 {
		t.Fatal("formal artifact did not contain the exact scoped native route")
	}
	route := compiled.NativePlans[0].Routes[0]
	if len(route.Candidates) != 2 || route.Candidates[0].Evidence != b || route.Candidates[1].Evidence != a ||
		route.Candidates[0].EgressID != "egress-b" || route.Candidates[1].EgressID != "egress-a" ||
		route.Candidates[0].Path.Family != traffic.family || route.Candidates[1].Path.Family != traffic.family ||
		route.Candidates[0].Path.Return.Status != domain.PathTraceArrived || route.Candidates[1].Path.Return.Status != domain.PathTraceArrived {
		t.Fatal("formal artifact changed order, PF observations, or return evidence")
	}
	scoped, err := compiler.VerifyOPNsenseRouteArtifact(artifact.Artifact, pfReleaseTenant, pfReleaseNode, pfReleaseScope, planHash)
	if err != nil || len(scoped.Routes) != 1 || scoped.Routes[0].Candidates[0].Evidence != b {
		t.Fatalf("node scope could not verify the authorized PF plan: %v", err)
	}
	if _, err := compiler.VerifyOPNsenseRouteArtifact(artifact.Artifact, pfReleaseTenant, pfReleaseNode, "other-scope", planHash); err == nil {
		t.Fatal("another node scope accepted the authorized PF plan")
	}
	compiled.NativePlans[0].Routes[0].Candidates[0].Evidence.Rule.TargetGateway = a.Rule.TargetGateway
	if _, err := compiler.VerifyOPNsenseRouteArtifact([]byte(testJSON(t, compiled)), pfReleaseTenant, pfReleaseNode, pfReleaseScope, planHash); err == nil {
		t.Fatal("a rewritten native gateway retained the authorized PlanHash")
	}
	reproducePFRelease(t, ctx, dir, inputs, valid, artifact.Artifact)
	t.Logf("both shipped replicas previewed the same signed-guest %s %s PF observations; the formal release and independent CLI reproduced PlanHash %s",
		traffic.family, protocol, planHash)
	requireStale := serveTestOPNsenseAssignment(t, ctx, dir, config, intent, authority, browser, peer, &work, b.Rule)
	if opnsenseSuccessorFixture() {
		a, b = readOPNsenseSuccessorObservations(t, ctx, a, b)
		inputs.Generation++
		inputs.Inventory = snapshot(domain.SnapshotInventory, "pf-vnet-2", inventory(
			servePFPathWitness(t, "egress-a", a, observed.MTU, traffic), servePFPathWitness(t, "egress-b", b, observed.MTU, traffic)))
		inputs.Capabilities = setCapabilities("pf-native-2", a, b)
		registerServeCompilationInputs(t, ctx, dir, config, inputs)
		valid = candidate(a.Rule.DestinationPort, a.Rule.DestinationPort, "egress-a", "egress-b")
		nextHash := preview(browser, pfReleaseTenant, valid, 1, http.StatusOK, "")
		if nextHash == planHash || nextHash != preview(peer, pfReleaseTenant, valid, 1, http.StatusOK, "") {
			t.Fatal("the successor did not produce a distinct and reproducible PlanHash")
		}
		verifyOPNsenseGuestSuccessor(t, ctx, dir, config, intent, browser, peer, release.WorkId, nextHash, valid)
		return
	}
	if opnsenseRebootFixture() || opnsenseReportFixture() {
		return
	}

	// Dropping just the alternate path leaves a registered observation set.
	// Compilation still rejects its use as a fallback, even for an existing Work.
	inputs.Generation = 2
	missingReturn := servePFPathWitness(t, "egress-a", a, observed.MTU, traffic)
	pathEvidence := missingReturn["path"].(domain.PathWitnessInput)
	pathEvidence.Trace.Return.Selections = pathEvidence.Trace.Return.Selections[:1]
	missingReturn["path"] = pathEvidence
	inputs.Inventory = snapshot(domain.SnapshotInventory, "pf-vnet-invalid-2", inventory(missingReturn, witnessB))
	badInputs := filepath.Join(dir, "broken-pf-observation.json")
	writeServeTestJSON(t, badInputs, inputs)
	if reply, err := exec.CommandContext(ctx, "/tmp/switchyard", "register-compilation-inputs", "--config",
		filepath.Join(dir, "compilation-operator.json"), "--inputs", badInputs).CombinedOutput(); err == nil || !bytes.Contains(reply, []byte("no-next-hop")) {
		t.Fatalf("formal registration accepted the broken return path or returned an unrelated error: %v (%s)", err, reply)
	}
	inputs.Inventory = snapshot(domain.SnapshotInventory, "pf-vnet-2", inventory(witnessB))
	registerServeCompilationInputs(t, ctx, dir, config, inputs)
	requireStale()
	preview(peer, pfReleaseTenant, valid, 1, http.StatusPreconditionFailed, "unreachable-path")
	code, _ = serveTestRequest(t, ctx, browser, http.MethodGet, path, nil, false)
	if code != http.StatusOK {
		t.Fatal("changed observation generation affected immutable historical artifact access")
	}
	t.Log("formal entry points rejected a widened PF selector, a deny-only change, a foreign tenant, a broken return and a missing alternate while historical bytes stayed available")
}

func serveTestOPNsenseAssignment(t *testing.T, ctx context.Context, dir string, config serveConfig, intent, authority *clientv3.Client,
	browser, peer *http.Client, work *v1.GetCommitWorkResponse, rule domain.OPNsenseFilterRule) func() {
	t.Helper()
	const original, renewal, alternate = "pf-initial", "pf-renewal", "pf-concurrent"
	encode := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	root := config.ETCD.Root
	tenant := root + "/tenants/" + encode(pfReleaseTenant)
	resource := tenant + "/resources/" + encode("policy") + "/current"
	prefix := tenant + "/nodes/" + encode(pfReleaseNode) + "/namespaces/" + encode(pfReleaseScope)
	operation := func(id string) string { return prefix + "/opnsense-operations/" + encode(id) }
	if opnsenseFollowFixture() {
		verifyOPNsenseAutomaticAssignment(t, ctx, config, intent, authority, browser, peer, work, rule, prefix, resource)
		return nil
	}
	serveTestNodeACL(t, ctx, authority, "recovery", config.Recovery.HeadKey, config.Recovery.HeadKey+"/epochs/"+encode(config.Recovery.Epoch))
	watermark := prefix + "/opnsense-confirmed"
	readKeys := []string{root + "/authority/writer-head", resource, resource + "-compilation-inputs-generation",
		prefix + "/opnsense-current", operation(original), operation(renewal), operation(alternate), watermark, prefix + "/opnsense-receipts/" + encode(original)}
	if opnsenseSuccessorFixture() {
		readKeys = append(readKeys, operation(pfSuccessorOperation), prefix+"/opnsense-receipts/"+encode(pfSuccessorOperation))
	}
	serveTestNodeACL(t, ctx, intent, "intent", readKeys...)
	writer := blockAuthorityConfig{Intent: config.ETCD, Recovery: config.Recovery}
	operatorFile := filepath.Join(dir, "pf-authorize.json")
	writeServeTestJSON(t, operatorFile, writer)
	issue := func(p domain.OPNsensePlanPermit) *exec.Cmd {
		t.Helper()
		file := filepath.Join(dir, "permit-"+p.OperationID+".json")
		writeServeTestJSON(t, file, p)
		return exec.CommandContext(ctx, "/tmp/switchyard", "authorize-opnsense", "--config", operatorFile, "--permit", file)
	}
	checkIssue := func(p domain.OPNsensePlanPermit, valid bool) {
		t.Helper()
		raw, err := issue(p).CombinedOutput()
		if (err == nil) != valid || !valid && !bytes.Contains(raw, []byte(etcd.ErrOPNsensePermit.Error())) {
			t.Fatalf("formal OPNsense authorization: %v (%s), expected valid=%v", err, raw, valid)
		}
	}
	reader := nodeOPNsensePlanConfig{Authority: writer}
	reader.Authority.Intent.CertFile = filepath.Join(dir, "intent-node.pem")
	reader.Authority.Intent.KeyFile = filepath.Join(dir, "intent-node-key.pem")
	reader.Authority.Recovery.ETCD.CertFile = filepath.Join(dir, "recovery-node.pem")
	reader.Authority.Recovery.ETCD.KeyFile = filepath.Join(dir, "recovery-node-key.pem")
	readerFile := filepath.Join(dir, "pf-node.json")
	request := func(p domain.OPNsensePlanPermit) etcd.OPNsensePlanRequest {
		return etcd.OPNsensePlanRequest{NodeRecoveryScope: p.NodeRecoveryScope, OperationID: p.OperationID, NodeFence: p.NodeFence,
			ExpectedCurrentRevision: p.ExpectedCurrentRevision, Leases: p.Leases}
	}
	read := func(req etcd.OPNsensePlanRequest, valid bool) {
		t.Helper()
		reader.Request = req
		writeServeTestJSON(t, readerFile, reader)
		var stderr bytes.Buffer
		cmd := exec.CommandContext(ctx, "/tmp/switchyard", "node-opnsense-plan", "--config", readerFile)
		cmd.Stderr = &stderr
		raw, err := cmd.Output()
		if (err == nil) != valid || !valid && (len(raw) != 0 || !strings.Contains(stderr.String(), etcd.ErrOPNsensePermit.Error())) {
			t.Fatalf("formal OPNsense plan read: %v (%s), expected valid=%v", err, stderr.String(), valid)
		}
		if !valid {
			return
		}
		var result etcd.OPNsenseAssignment
		if json.Unmarshal(raw, &result) != nil || result.Permit.OperationID != req.OperationID || result.Permit.ReleaseWorkID != work.WorkId ||
			result.Permit.NodeFence != req.NodeFence || result.Permit.PlanHash != work.PlanHash || result.Permit.ArtifactDigest != work.ArtifactDigest ||
			compiler.VerifyOPNsenseNodeArtifact(result.Artifact, req.TenantID, req.NodeID, req.NamespaceID, work.PlanHash) != nil ||
			len(result.Artifact.Plan.Routes) != 1 || result.Artifact.Plan.Routes[0].Candidates[0].Evidence.Rule != rule {
			t.Fatal("scoped assignment did not preserve the exact native program and global proof")
		}
	}
	p := domain.OPNsensePlanPermit{NodeRecoveryScope: domain.NodeRecoveryScope{TenantID: pfReleaseTenant, NodeID: pfReleaseNode, NamespaceID: pfReleaseScope},
		OperationID: original, AuthorityEpoch: config.Recovery.Epoch, AuthorityGeneration: 1, NodeFence: 1, ReleaseResourceID: "policy",
		ReleaseWorkID: work.WorkId, TargetRevision: work.Revision, InputGeneration: 1, PlanHash: work.PlanHash, ArtifactDigest: work.ArtifactDigest,
		ExpiresAt: time.Now().Add(time.Minute).UTC().Format(time.RFC3339), Leases: []domain.OPNsenseRuleLease{{UUID: rule.UUID, Lease: rule.Lease}}}
	if mode := os.Getenv("SWITCHYARD_PF_TEST_APPLY"); mode == "timeout-reload" || mode == "conflict-reload" {
		p.ExpiresAt = time.Now().Add(2 * time.Minute).UTC().Format(time.RFC3339)
	}
	if os.Getenv("SWITCHYARD_PF_TEST_APPLY") == "observe-receipt" {
		p.ExpiresAt = time.Now().Add(48 * time.Second).UTC().Format(time.RFC3339)
	}
	read(request(p), false)
	bad := p
	bad.ExpiresAt = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	checkIssue(bad, false)
	bad = p
	bad.TenantID = "tenant-b"
	checkIssue(bad, false)
	bad = p
	bad.ArtifactDigest = strings.Repeat("b", 64)
	checkIssue(bad, false)
	bad = p
	bad.Leases = []domain.OPNsenseRuleLease{{UUID: rule.UUID, Lease: "unowned"}}
	checkIssue(bad, false)
	checkIssue(p, true)
	checkIssue(p, true)
	read(request(bad), false)
	bad = p
	bad.NamespaceID = "unowned"
	read(request(bad), false)
	read(request(p), true)
	if os.Getenv("SWITCHYARD_SERVE_TEST_MODE") == "serve-opnsense-release" {
		if _, err := intent.Put(ctx, watermark, `{"unverified":true}`); err != nil {
			t.Fatal(err)
		}
		checkIssue(p, false)
		read(request(p), false)
		if _, err := intent.Delete(ctx, watermark); err != nil {
			t.Fatal(err)
		}
		checkIssue(p, true)
		read(request(p), true)
		t.Log("formal first activation and exact issuance replay refused an unknown installed watermark")
	}
	if os.Getenv("SWITCHYARD_SERVE_TEST_MODE") == pfLiveServeMode {
		verifyOPNsenseGuestPreparation(t, ctx, request(p), work.PlanHash)
		if opnsenseSignedReceiptFixture() {
			verifyOPNsenseGuestReceipt(t, ctx, dir, operatorFile, prefix, intent, browser, peer, p)
		}
	}
	if opnsenseSignedReceiptFixture() {
		// This fixture continues from the confirmed assignment without renewals.
		return nil
	}
	next, competitor := p, p
	next.OperationID, next.NodeFence = renewal, 2
	competitor.OperationID, competitor.NodeFence = alternate, 2
	if opnsenseCurrentObservationFixture() {
		next.ExpiresAt = time.Now().Add(time.Minute).UTC().Format(time.RFC3339)
		competitor.ExpiresAt = next.ExpiresAt
	}
	type result struct {
		permit domain.OPNsensePlanPermit
		output []byte
		err    error
	}
	completed := make(chan result, 2)
	for _, candidate := range []domain.OPNsensePlanPermit{next, competitor} {
		cmd := issue(candidate)
		go func() {
			out, err := cmd.CombinedOutput()
			completed <- result{candidate, out, err}
		}()
	}
	var winner domain.OPNsensePlanPermit
	for range 2 {
		result := <-completed
		if result.err == nil {
			if winner.OperationID != "" {
				t.Fatal("concurrent issuers committed two operations for one fence")
			}
			winner = result.permit
		} else if !bytes.Contains(result.output, []byte(etcd.ErrOPNsensePermit.Error())) {
			t.Fatalf("concurrent issuer failed outside the fence: %v (%s)", result.err, result.output)
		}
	}
	if winner.OperationID == "" {
		t.Fatal("no concurrent issuer won the next fence")
	}
	checkIssue(winner, true)
	read(request(p), false)
	read(request(winner), true)
	t.Log("official scoped OPNsense issuance and mTLS claim verified the genuine PF plan, exact replay, competing fences and foreign, expired or mismatched inputs")
	return func() {
		read(request(winner), false)
		checkIssue(winner, false)
		t.Log("advancing frozen inputs revoked the OPNsense claim and reissue while historical Work persisted")
	}
}

func reproducePFRelease(t *testing.T, ctx context.Context, dir string, inputs domain.CompilationInputs, intent, expected []byte) {
	t.Helper()
	args := []string{"compile", "--tenant", pfReleaseTenant, "--compiler-version", compiler.OPNsenseRouteReleaseCompiler}
	for _, input := range []struct {
		kind, version string
		content       []byte
	}{
		{"intent", "resource-" + serveTestDigest([]byte("policy")) + ".1.1", intent},
		{"inventory", inputs.Inventory.Version, inputs.Inventory.Content},
		{"capabilities", inputs.Capabilities.Version, inputs.Capabilities.Content},
		{"rule-sources", inputs.Sources.Version, inputs.Sources.Content},
	} {
		path := filepath.Join(dir, "compile-pf-"+input.kind+".json")
		writeServeTestFile(t, path, input.content)
		args = append(args, "--"+input.kind, path, "--"+input.kind+"-version", input.version)
	}
	result, err := exec.CommandContext(ctx, "/tmp/switchyard", args...).Output()
	if err != nil || !bytes.Equal(bytes.TrimSuffix(result, []byte{'\n'}), expected) {
		t.Fatalf("independent CLI compilation did not reproduce formal OPNsense bytes: %v", err)
	}
}

// Reflect the measured VNET wiring. The control plane still verifies every
// hop, packet class, gateway binding and reciprocal route.
func servePFPathWitness(t *testing.T, egress string, evidence domain.OPNsenseRuleEvidence, mtu uint32, traffic pfReleaseTraffic) map[string]any {
	t.Helper()
	rule := evidence.Rule
	gateway := rule.TargetGateway
	uplink := netip.PrefixFrom(gateway.NextHop, traffic.uplinkBits).Masked()
	lan := traffic.lan
	edge := strings.TrimSuffix(gateway.Device, "a") + "b"
	packetClass := compiler.PacketClass{
		Source: compiler.AddressClass{First: rule.Source, Last: rule.Source}, Destination: compiler.AddressClass{First: rule.Destination, Last: rule.Destination},
		Protocols: []uint16{traffic.protocol}, Ports: &domain.PortRange{First: rule.DestinationPort, Last: rule.DestinationPort},
	}
	reverse := packetClass
	reverse.Source, reverse.Destination = reverse.Destination, reverse.Source
	reverse.Ports = &domain.PortRange{First: 0, Last: 65535}
	direction := func(name, firstNode, firstInterface, middleInterface, lastNode, lastInterface, outOne, outTwo string,
		class compiler.PacketClass, gateways [2]netip.Addr, connected, selected [2]netip.Prefix,
	) (domain.DirectionalPathInput, []domain.PathHopObservation, []map[string]any) {
		result := domain.DirectionalPathInput{StartStateID: name + "-start", GoalStateID: name + "-goal", Complete: true,
			Snapshot: domain.PathSnapshotRef{SourceID: egress + "-" + name, Version: "isolated-vnet-1", Digest: evidence.PFRulesDigest}}
		makeState := func(id, node, incoming, context string) domain.ForwardingState {
			return domain.ForwardingState{ID: id, TenantID: pfReleaseTenant, Family: traffic.family,
				NodeID: node, PacketContextID: name, IngressInterfaceID: incoming, RoutingContextID: context}
		}
		result.States = []domain.ForwardingState{
			makeState(result.StartStateID, firstNode, firstInterface, "vnet"),
			makeState(name+"-router", pfReleaseNode, middleInterface, "fib-0"),
			makeState(result.GoalStateID, lastNode, lastInterface, "vnet"),
		}
		var hops []domain.PathHopObservation
		var regions []map[string]any
		for i, out := range []string{outOne, outTwo} {
			selection := domain.ForwardingSelection{StateID: result.States[i].ID, Kind: domain.ForwardSelected,
				NextStateID: result.States[i+1].ID, RouteID: name + "-" + out, NextHopID: out + "-neighbor",
				OutgoingInterfaceID: out, LinkID: strings.TrimRight(out, "ab") + "-link"}
			result.Selections = append(result.Selections, selection)
			hops = append(hops, domain.PathHopObservation{Selection: selection, ReceivingInterfaceID: result.States[i+1].IngressInterfaceID,
				Link: domain.PathLinkIP, SelectedPrefix: selected[i], Gateway: gateways[i],
				ConnectedPrefix: connected[i], OutgoingMTU: mtu, IncomingMTU: mtu})
			regions = append(regions, map[string]any{"selection": selection, "packets": map[string]any{
				"source": class.Source, "destination": class.Destination, "protocols": class.Protocols,
				"destinationPorts": map[string]uint16{"first": class.Ports.First, "last": class.Ports.Last},
			}})
		}
		return result, hops, regions
	}
	forward, fHops, fRegions := direction("forward", "source-vnet", "epair0b", rule.Device, egress, edge, "epair0b", gateway.Device,
		packetClass, [2]netip.Addr{lan.Addr().Next(), gateway.NextHop}, [2]netip.Prefix{lan, uplink},
		[2]netip.Prefix{traffic.defaultRoute, netip.PrefixFrom(rule.Destination, rule.Destination.BitLen())})
	reply, rHops, rRegions := direction("return", egress, edge, gateway.Device, "source-vnet", "epair0b", edge, rule.Device,
		reverse, [2]netip.Addr{uplink.Addr().Next(), {}}, [2]netip.Prefix{uplink, lan}, [2]netip.Prefix{traffic.defaultRoute, lan})
	return map[string]any{"nodeId": pfReleaseNode, "subjectId": pfReleaseSubject, "egressId": egress, "namespaceId": pfReleaseScope,
		"path": domain.PathWitnessInput{Trace: domain.PathTraceInput{TenantID: pfReleaseTenant, Family: traffic.family, Forward: forward, Return: reply},
			PacketContexts: []domain.PathPacketContext{
				{ID: "forward", Source: rule.Source, Destination: rule.Destination, Length: mtu},
				{ID: "return", Source: rule.Destination, Destination: rule.Source, Length: mtu},
			}, ForwardHops: fHops, ReturnHops: rHops, IngressSourceRange: netip.PrefixFrom(rule.Source, rule.Source.BitLen())},
		"regions": map[string]any{"forward": fRegions, "return": rRegions}}
}
