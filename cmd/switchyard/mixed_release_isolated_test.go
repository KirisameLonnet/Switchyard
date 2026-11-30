//go:build switchyard_isolated_test && linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

const mixedReleaseMode = "serve-mixed-release"
const mixedScheduleMode = "serve-mixed-schedule"
const mixedStageMode = "serve-mixed-stages"
const mixedStageScheduleMode = "serve-mixed-stage-schedule"
const mixedNativeMode = "serve-mixed-native"
const mixedRestoreMode = "serve-mixed-restore"
const mixedRouteRecoveryMode = "serve-mixed-route-recovery"
const mixedTakeoverMode = "serve-mixed-takeover"

func mixedStageScheduledMode(mode string) bool {
	return mode == mixedStageScheduleMode || mode == mixedRouteRecoveryMode || mode == mixedTakeoverMode
}

func mixedServeMode(mode string) bool {
	return mode == mixedReleaseMode || mode == mixedScheduleMode || mode == mixedRestoreMode || mixedStageTransportMode(mode)
}

func mixedStageTransportMode(mode string) bool {
	return mode == mixedStageMode || mixedStageScheduledMode(mode) || mode == linuxStageReturnMode || mode == mixedNativeMode
}

var mixedLinuxScope = domain.NodeRecoveryScope{TenantID: "tenant-a", NodeID: "n1", NamespaceID: "ns"}
var mixedPFScope = domain.NodeRecoveryScope{TenantID: "tenant-a", NodeID: "n2", NamespaceID: "pf"}

type mixedReleaseSigners struct {
	linux ed25519.PrivateKey
	pf    ed25519.PrivateKey
}

func newMixedReleaseSigners(t *testing.T) (mixedReleaseSigners, []domain.NodeRecoverySigner) {
	t.Helper()
	key := func(scope domain.NodeRecoveryScope) (ed25519.PrivateKey, domain.NodeRecoverySigner) {
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return private, domain.NodeRecoverySigner{Scope: scope, PublicKey: base64.RawURLEncoding.EncodeToString(public)}
	}
	linux, ls := key(mixedLinuxScope)
	pf, ps := key(mixedPFScope)
	return mixedReleaseSigners{linux: linux, pf: pf}, []domain.NodeRecoverySigner{ls, ps}
}

func serveTestMixedRelease(t *testing.T, ctx context.Context, dir string, config serveConfig, intent, authority *clientv3.Client,
	first, second *http.Client, signers mixedReleaseSigners, serverPEM []byte, machines serveTestMachineCertificates,
	replicas routedSchedulingReplicas,
) {
	t.Helper()
	mode := os.Getenv("SWITCHYARD_SERVE_TEST_MODE")
	var snapshots []domain.Snapshot
	if mode == mixedNativeMode {
		snapshots = mixedNativeSnapshots(t, ctx, dir, config, intent, authority, serverPEM, machines, signers)
	} else if err := readAuthorizeInput("/tmp/mixed-inputs.json", &snapshots, 200<<10); err != nil || len(snapshots) != 4 {
		t.Fatalf("missing isolated mixed release inputs: %v", err)
	}
	if mode == linuxStageReturnMode {
		withNativeLinuxReturnSnapshots(t, snapshots)
	}
	inputs := domain.CompilationInputs{TenantID: mixedLinuxScope.TenantID, ResourceID: "policy", Generation: 1}
	var candidate []byte
	for _, snapshot := range snapshots {
		snapshot.Content = bytes.ReplaceAll(snapshot.Content, []byte(`"tenant"`), []byte(`"tenant-a"`))
		snapshot.Digest = serveTestDigest(snapshot.Content)
		switch snapshot.Kind {
		case domain.SnapshotIntent:
			candidate = snapshot.Content
		case domain.SnapshotInventory:
			inputs.Inventory = snapshot
		case domain.SnapshotCapabilities:
			inputs.Capabilities = snapshot
		case domain.SnapshotSources:
			inputs.Sources = snapshot
		}
	}
	registerServeCompilationInputs(t, ctx, dir, config, inputs)
	intentJSON := base64.StdEncoding.EncodeToString(candidate)
	preview := func(client *http.Client, tenant string, want int) string {
		t.Helper()
		body := []byte(testJSON(t, map[string]any{"tenantId": tenant, "resourceId": "policy", "createIfAbsent": true, "candidate": intentJSON}))
		code, data := serveTestRequest(t, ctx, client, http.MethodPost, "/v1/intent:preview", body, true)
		if mode == mixedNativeMode && code == http.StatusServiceUnavailable && bytes.Contains(data, []byte(`"PREVIEW_UNAVAILABLE"`)) {
			code, data = serveTestRequest(t, ctx, client, http.MethodPost, "/v1/intent:preview", body, true)
		}
		if code != want {
			t.Fatalf("official mixed preview returned %d, wanted %d: %s", code, want, data)
		}
		if want != http.StatusOK {
			return ""
		}
		var response v1.PreviewIntentResponse
		if protojson.Unmarshal(data, &response) != nil || len(response.PlanHash) != 64 || response.CandidateDigest != serveTestDigest(candidate) {
			t.Fatalf("unexpected mixed preview: %s", data)
		}
		return response.PlanHash
	}
	preview(second, "tenant-b", http.StatusForbidden)
	hash := preview(first, inputs.TenantID, http.StatusOK)
	if preview(second, inputs.TenantID, http.StatusOK) != hash {
		t.Fatal("two live replicas compiled different mixed PlanHash values")
	}
	body := []byte(testJSON(t, map[string]any{"tenantId": inputs.TenantID, "resourceId": "policy", "createIfAbsent": true,
		"requestId": "mixed-request", "idempotencyKey": "mixed-once", "intentJson": intentJSON, "planHash": hash}))
	code, data := serveTestRequest(t, ctx, second, http.MethodPost, "/v1/intent:submit", body, true)
	var published v1.SubmitIntentResponse
	if code != http.StatusOK || protojson.Unmarshal(data, &published) != nil || published.Revision != 1 || published.WorkId == "" {
		t.Fatalf("official mixed commit returned %d: %s", code, data)
	}
	workQuery := "?tenantId=tenant-a&resourceId=policy&workId=" + published.WorkId
	code, data = serveTestRequest(t, ctx, first, http.MethodGet, "/v1/commit-work/artifact"+workQuery, nil, false)
	var artifact v1.GetCommitWorkArtifactResponse
	if code != http.StatusOK || protojson.Unmarshal(data, &artifact) != nil || artifact.PlanHash != hash ||
		artifact.ArtifactDigest != serveTestDigest(artifact.Artifact) {
		t.Fatalf("official mixed download returned %d: %s", code, data)
	}
	release := domain.RouteStageRelease{ResourceID: "policy", WorkID: published.WorkId, Revision: published.Revision,
		InputGeneration: inputs.Generation, PlanHash: hash, ArtifactDigest: artifact.ArtifactDigest}
	if mode == mixedRestoreMode {
		verifyMixedReleaseRestore(t, ctx, dir, config, intent, first, second, artifact)
		return
	}
	if mode == mixedNativeMode {
		verifyMixedNativeStages(t, ctx, dir, config, intent, authority, first, second, signers, release, workQuery, artifact.Artifact, serverPEM, machines, replicas, inputs, candidate)
		return
	}
	if mode == mixedStageMode {
		nodes := newMixedStageNodeClients(t, serverPEM, machines)
		verifyMixedStages(t, ctx, dir, config, intent, first, second, signers, release, workQuery, nodes)
		return
	}
	if mixedStageScheduledMode(mode) {
		verifyMixedStageSchedule(t, ctx, dir, config, intent, first, second, signers, hash, workQuery,
			newMixedStageNodeClients(t, serverPEM, machines), replicas, inputs, candidate)
		return
	}
	if mode == linuxStageReturnMode {
		verifyLinuxStageReturn(t, ctx, dir, config, intent, authority, first, second, signers, release, workQuery, artifact.Artifact, serverPEM, machines, replicas, inputs, candidate)
		return
	}
	linux, pf, err := compiler.MixedRouteReleasePlans(artifact.Artifact, inputs.TenantID, hash)
	if err != nil || len(linux) != 1 || len(pf) != 1 || len(linux[0].Program.Routes) != 1 || len(pf[0].Routes) != 1 ||
		!slices.Equal(linux[0].PrerequisiteScopes, []compiler.RouteScope{{NodeID: mixedPFScope.NodeID, NamespaceID: mixedPFScope.NamespaceID}}) ||
		len(pf[0].PrerequisiteScopes) != 0 {
		t.Fatal("the formal publication did not retain both scoped programs and dependency order")
	}
	t.Logf("live replicas previewed, committed and downloaded one mixed release with PlanHash %s", hash)
	expiry := time.Now().Add(2 * time.Minute).UTC().Format(time.RFC3339)
	native := linux[0].Program
	linuxPermit := domain.RoutedPlanPermit{TenantID: inputs.TenantID, NodeID: native.NodeID, NamespaceID: native.NamespaceID,
		OperationID: "linux-mixed", ScopedOperation: true, ReleaseResourceID: "policy", ReleaseWorkID: published.WorkId,
		TargetRevision: 1, InputGeneration: 1, AuthorityEpoch: config.Recovery.Epoch, AuthorityGeneration: 1, NodeFence: 1,
		PlanHash: hash, ArtifactDigest: artifact.ArtifactDigest, ExpiresAt: expiry,
		Leases: domain.RoutedPlanLeases{Prerouting: native.Prerouting.LeaseID, Forwarding: native.Forwarding.LeaseID,
			Egresses: []string{native.Routes[0].EgressLeaseID}}}
	rule := pf[0].Routes[0].Candidates[0].Evidence.Rule
	pfPermit := domain.OPNsensePlanPermit{NodeRecoveryScope: mixedPFScope, OperationID: "pf-mixed",
		ReleaseResourceID: "policy", ReleaseWorkID: published.WorkId, TargetRevision: 1, InputGeneration: 1,
		AuthorityEpoch: config.Recovery.Epoch, AuthorityGeneration: 1, NodeFence: 1, PlanHash: hash, ArtifactDigest: artifact.ArtifactDigest,
		ExpiresAt: expiry, Leases: []domain.OPNsenseRuleLease{{UUID: rule.UUID, Lease: rule.Lease}}}
	if os.Getenv("SWITCHYARD_SERVE_TEST_MODE") == mixedScheduleMode {
		verifyMixedAutomatic(t, ctx, dir, config, intent, signers, linuxPermit, pfPermit)
		return
	}
	verifyMixedDependencyGate(t, ctx, dir, config, intent, authority, first, second, signers, linuxPermit, pfPermit, workQuery)
}

func verifyMixedDependencyGate(t *testing.T, ctx context.Context, dir string, config serveConfig, intent, authority *clientv3.Client,
	first, second *http.Client, signers mixedReleaseSigners, linuxPermit domain.RoutedPlanPermit, pfPermit domain.OPNsensePlanPermit, workQuery string,
) {
	t.Helper()
	operator := blockAuthorityConfig{Intent: config.ETCD, Recovery: config.Recovery}
	operatorFile := filepath.Join(dir, "mixed-operator.json")
	input := filepath.Join(dir, "mixed-operation.json")
	writeServeTestJSON(t, operatorFile, operator)
	run := func(command, flag string, payload any, rejection string) []byte {
		t.Helper()
		writeServeTestJSON(t, input, payload)
		out, err := exec.CommandContext(ctx, "/tmp/switchyard", command, "--config", operatorFile, flag, input).CombinedOutput()
		if (err == nil) != (rejection == "") || rejection != "" && !bytes.Contains(out, []byte(rejection)) {
			t.Fatalf("%s returned %v (%s), wanted error %q", command, err, out, rejection)
		}
		return out
	}
	checkWork := func(client *http.Client, phase, linux, pf v1.RoutedInstallationPhase) {
		t.Helper()
		path := "/v1/commit-work" + workQuery
		code, data := serveTestRequest(t, ctx, client, http.MethodGet, path, nil, false)
		if code == http.StatusServiceUnavailable && bytes.Contains(data, []byte(`"WORK_UNAVAILABLE"`)) {
			t.Logf("mixed Work at %s was temporarily unavailable; repeating the exact read once", phase)
			code, data = serveTestRequest(t, ctx, client, http.MethodGet, path, nil, false)
		}
		var work v1.GetCommitWorkResponse
		if code != http.StatusOK || protojson.Unmarshal(data, &work) != nil || work.PlanHash != linuxPermit.PlanHash {
			t.Fatalf("official mixed Work read for %s (Linux %s, PF %s) returned %d: %s", phase, linux, pf, code, data)
		}
		report := work.GetRoutedInstallation()
		nodes := report.GetNodes()
		if report.GetPhase() != phase || report.GetDesiredRevision() != 1 || len(nodes) != 2 ||
			nodes[0].GetNodeId() != mixedLinuxScope.NodeID || nodes[0].GetPhase() != linux ||
			nodes[1].GetNodeId() != mixedPFScope.NodeID || nodes[1].GetPhase() != pf {
			t.Fatalf("unexpected aggregate or per-platform Work phases: %s", report)
		}
	}
	const awaiting = v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_AWAITING_CONFIRMATION
	const confirmed = v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED
	const unknown = v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_UNKNOWN
	const partial = v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_PARTIAL
	checkWork(first, awaiting, awaiting, awaiting)
	run("authorize-opnsense", "--permit", pfPermit, "")
	run("authorize-routed", "--permit", linuxPermit, etcd.ErrRoutedDependency.Error())

	// Fixture signatures exercise the actual receiving paths and evidence
	// fences. No native guest or packet path is part of this control-plane test.
	pfProof, err := domain.SignOPNsenseInstallation(domain.OPNsenseInstallation{SchemaVersion: domain.OPNsenseReceiptVersion,
		AuthorityID: config.Recovery.AuthorityID, Permit: pfPermit, RulesDigest: serveTestDigest([]byte("fixture-pf-rules")),
		ManagementDigest: serveTestDigest([]byte("fixture-pf-management"))}, signers.pf)
	if err != nil {
		t.Fatal(err)
	}
	run("record-opnsense-receipt", "--receipt", pfProof, "")
	checkWork(second, partial, awaiting, confirmed)
	run("authorize-routed", "--permit", linuxPermit, etcd.ErrRoutedDependency.Error())

	encode := func(id string) string { return base64.RawURLEncoding.EncodeToString([]byte(id)) }
	tenant := config.ETCD.Root + "/tenants/" + encode(linuxPermit.TenantID)
	scopeKey := func(scope domain.NodeRecoveryScope) string {
		return tenant + "/nodes/" + encode(scope.NodeID) + "/namespaces/" + encode(scope.NamespaceID)
	}
	pfKey := scopeKey(mixedPFScope)
	linuxKey := scopeKey(mixedLinuxScope)
	watermark := pfKey + "/opnsense-confirmed"
	history := pfKey + "/opnsense-receipts/" + encode(pfPermit.OperationID)
	conflictKey := pfKey + "/opnsense-conflict/" + encode(config.Recovery.Epoch)
	pointer := tenant + "/resources/" + encode("policy") + "/current"
	serveTestNodeACL(t, ctx, authority, "recovery", config.Recovery.HeadKey, config.Recovery.HeadKey+"/epochs/"+encode(config.Recovery.Epoch))
	serveTestNodeACL(t, ctx, intent, "intent", config.ETCD.Root+"/authority/writer-head", pointer, pointer+"-compilation-inputs-generation",
		linuxKey+"/routed-current", linuxKey+"/routed-operations/"+encode(linuxPermit.OperationID), pfKey+"/opnsense-current",
		pfKey+"/opnsense-operations/"+encode(pfPermit.OperationID), history, watermark, pfKey+"/opnsense-ready/"+encode(config.Recovery.Epoch), conflictKey)
	conflictHistory := conflictKey + "/history/"
	if _, err := intent.RoleGrantPermission(ctx, "fixture-node", conflictHistory, clientv3.GetPrefixRangeEnd(conflictHistory), clientv3.PermissionType(clientv3.PermRead)); err != nil {
		t.Fatal(err)
	}
	node := operator
	node.Intent.CertFile, node.Intent.KeyFile = filepath.Join(dir, "intent-node.pem"), filepath.Join(dir, "intent-node-key.pem")
	node.Recovery.ETCD.CertFile, node.Recovery.ETCD.KeyFile = filepath.Join(dir, "recovery-node.pem"), filepath.Join(dir, "recovery-node-key.pem")
	request := etcd.RoutedPlanRequest{TenantID: linuxPermit.TenantID, NodeID: linuxPermit.NodeID, NamespaceID: linuxPermit.NamespaceID,
		OperationID: linuxPermit.OperationID, ScopedOperation: true, NodeFence: 1, Leases: linuxPermit.Leases}
	nodeFile := filepath.Join(dir, "mixed-linux.json")
	writeServeTestJSON(t, nodeFile, nodeRoutedPlanConfig{Authority: node, Request: request})
	claim := func(accept bool) {
		t.Helper()
		out, err := exec.CommandContext(ctx, "/tmp/switchyard", "node-routed-plan", "--config", nodeFile).CombinedOutput()
		if (err == nil) != accept || !accept && !bytes.Contains(out, []byte(etcd.ErrRoutedPermit.Error())) {
			t.Fatalf("mixed Linux claim valid=%t, wanted %t: %v (%s)", err == nil, accept, err, out)
		}
		if accept {
			var assignment etcd.RoutedAssignment
			if json.Unmarshal(out, &assignment) != nil || !reflect.DeepEqual(assignment.Permit, linuxPermit) ||
				compiler.VerifyLinuxHostNodeArtifact(assignment.Artifact, linuxPermit.TenantID, linuxPermit.NodeID, linuxPermit.NamespaceID, linuxPermit.PlanHash) != nil {
				t.Fatal("the Linux node failed to verify the exact mixed PlanHash and permit")
			}
		}
	}
	ready := func(stamp time.Time, key ed25519.PrivateKey) domain.SignedOPNsenseReadiness {
		t.Helper()
		proof, err := domain.SignOPNsenseReadiness(domain.OPNsenseReadiness{SchemaVersion: domain.OPNsenseReadinessVersion,
			AuthorityID: config.Recovery.AuthorityID, Permit: pfPermit, ObservedAt: stamp.UTC().Format(time.RFC3339Nano),
			ReceiptDigest: serveTestDigest([]byte(testJSON(t, pfProof))), RulesDigest: pfProof.Installation.RulesDigest,
			ManagementDigest: pfProof.Installation.ManagementDigest}, key)
		if err != nil {
			t.Fatal(err)
		}
		return proof
	}
	run("record-opnsense-readiness", "--observation", ready(time.Now(), signers.linux), domain.ErrOPNsenseReadiness.Error())
	run("record-opnsense-readiness", "--observation", ready(time.Now().Add(-time.Minute), signers.pf), domain.ErrOPNsenseReadiness.Error())
	sample := ready(time.Now().Add(-8*time.Second), signers.pf)
	run("record-opnsense-readiness", "--observation", sample, "")
	run("authorize-routed", "--permit", linuxPermit, "")
	claim(true)
	proof, err := domain.SignRoutedInstallation(domain.RoutedInstallation{SchemaVersion: domain.RoutedReceiptVersion,
		AuthorityID: config.Recovery.AuthorityID, Permit: linuxPermit, GuardDigest: serveTestDigest([]byte("fixture-guard")),
		ClassifierDigest: serveTestDigest([]byte("fixture-classifier")), RouteDigest: serveTestDigest([]byte("fixture-route"))}, signers.linux)
	if err != nil {
		t.Fatal(err)
	}
	expire := sample.Observation.Time().Add(domain.OPNsenseReadinessLifetime)
	waitServeTestWithin(t, ctx, nil, 28*time.Second, "exact signed prerequisite expiry", func() bool { return !time.Now().Before(expire) })
	claim(false)
	run("authorize-routed", "--permit", linuxPermit, etcd.ErrRoutedDependency.Error())
	run("record-routed-receipt", "--receipt", proof, etcd.ErrRoutedDependency.Error())
	checkWork(first, partial, awaiting, confirmed)
	run("record-opnsense-readiness", "--observation", ready(time.Now(), signers.pf), "")
	claim(true)
	run("authorize-routed", "--permit", linuxPermit, "")
	run("record-routed-receipt", "--receipt", proof, "")
	checkWork(first, confirmed, confirmed, confirmed)
	checkWork(second, confirmed, confirmed, confirmed)
	browserStage := func(stage string) {
		if os.Getenv("SWITCHYARD_ROUTED_WORK_BROWSER") == "3" {
			serveRoutedBrowserStage(t, ctx, "mixed-"+stage, pfPermit.ReleaseWorkID)
		}
	}
	browserStage("confirmed")
	verifyMixedOPNsenseConflict(t, ctx, operator, node, linuxPermit, pfProof, signers.pf,
		func(value domain.SignedOPNsenseReadiness, want string) {
			run("record-opnsense-readiness", "--observation", value, want)
		},
		func() domain.SignedOPNsenseReadiness { return ready(time.Now(), signers.pf) }, claim,
		func(phase v1.RoutedInstallationPhase) {
			checkWork(first, phase, confirmed, phase)
			checkWork(second, phase, confirmed, phase)
		}, browserStage)
	if _, err := intent.Put(ctx, watermark, testJSON(t, pfProof)); err != nil {
		t.Fatal(err)
	}
	claim(false)
	checkWork(second, unknown, confirmed, unknown)
	browserStage("unknown")
	t.Log("the Linux gate required fresh signed OPNsense evidence; expiry refused activation, renewed evidence reopened the same permit, and non-atomic history made the PF Work unknown")
}
