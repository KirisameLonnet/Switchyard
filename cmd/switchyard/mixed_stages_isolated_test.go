//go:build switchyard_isolated_test && linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

// The control plane and commands are real. These fixture signatures test
// the issue, claim and reception fences, without claiming native execution.
func verifyMixedStages(t *testing.T, ctx context.Context, dir string, config serveConfig, intent *clientv3.Client,
	first, second *http.Client, signers mixedReleaseSigners, release domain.RouteStageRelease, query string,
) {
	t.Helper()
	operator := filepath.Join(dir, "stage-authority.json")
	input := filepath.Join(dir, "stage-input.json")
	writeServeTestJSON(t, operator, blockAuthorityConfig{Intent: config.ETCD, Recovery: config.Recovery})
	run := func(command string, value any, accept bool) []byte {
		t.Helper()
		writeServeTestJSON(t, input, value)
		output, err := exec.CommandContext(ctx, "/tmp/switchyard", command, "--config", operator, "--input", input).CombinedOutput()
		if (err == nil) != accept {
			t.Fatalf("%s acceptance=%t: %v (%s)", command, accept, err, output)
		}
		return output
	}
	assign := func(scope domain.NodeRecoveryScope, platform string) domain.RouteStageAssignment {
		t.Helper()
		request := routeStageAssignRequest{scope, platform, release}
		output := run("assign-route-stages", request, true)
		var assignment domain.RouteStageAssignment
		if json.Unmarshal(output, &assignment) != nil || assignment.Scope != scope || assignment.Platform != platform ||
			assignment.Release != release || assignment.Fence != 1 {
			t.Fatalf("unexpected staged assignment: %s", output)
		}
		if retry := run("assign-route-stages", request, true); !bytes.Equal(retry, output) {
			t.Fatal("exact assignment replay changed its fence")
		}
		return assignment
	}
	issue := func(a domain.RouteStageAssignment, stage domain.NativeStage, id string, ttl uint32, accept bool) domain.RouteStagePermit {
		t.Helper()
		output := run("issue-route-stage", routeStageIssueRequest{a, stage, id, ttl}, accept)
		var permit domain.RouteStagePermit
		if accept && (json.Unmarshal(output, &permit) != nil || !permit.Valid() ||
			permit.Target.Stage != stage || permit.Assignment != a || permit.OperationID != id) {
			t.Fatalf("wrong stage permit: %s", output)
		}
		return permit
	}
	sign := func(permit domain.RouteStagePermit, key ed25519.PrivateKey) domain.SignedRouteStageReceipt {
		t.Helper()
		proof, err := domain.SignRouteStageReceipt(domain.RouteStageReceipt{SchemaVersion: domain.RouteStageReceiptVersion,
			Permit: permit, ObservedAt: time.Now().UTC().Format(time.RFC3339Nano),
			ObservationDigest: serveTestDigest([]byte("fixture-native-" + permit.OperationID)),
			JournalDigest:     serveTestDigest([]byte("fixture-journal-" + permit.OperationID))}, key)
		if err != nil {
			t.Fatal(err)
		}
		return proof
	}
	claim := func(permit domain.RouteStagePermit, accept bool) {
		t.Helper()
		out := run("claim-route-stage", permit, accept)
		if accept {
			scope := compiler.StagedRouteScope{RouteScope: compiler.RouteScope{NodeID: permit.Target.Scope.NodeID,
				NamespaceID: permit.Target.Scope.NamespaceID}, Platform: compiler.RoutePlatform(permit.Target.Platform)}
			if _, operation, err := compiler.VerifyStagedRouteNodeArtifact(out, permit.Target.Scope.TenantID, scope,
				permit.Target.Stage, permit.Assignment.Release.PlanHash); err != nil || operation.Local.Identity(permit.Target.Scope.TenantID) != permit.Target {
				t.Fatalf("claimed bytes did not verify for the exact native stage: %v", err)
			}
		}
	}
	complete := func(permit domain.RouteStagePermit, key ed25519.PrivateKey) domain.SignedRouteStageReceipt {
		t.Helper()
		claim(permit, true)
		signed := sign(permit, key)
		run("record-route-stage-receipt", signed, true)
		return signed
	}
	checkWork := func(phase v1.RoutedInstallationPhase, installed int) {
		t.Helper()
		for _, client := range []*http.Client{first, second} {
			code, body := serveTestRequest(t, ctx, client, http.MethodGet, "/v1/commit-work"+query, nil, false)
			var actual v1.GetCommitWorkResponse
			if code != http.StatusOK || protojson.Unmarshal(body, &actual) != nil {
				t.Fatalf("official staged Work returned %d: %s", code, body)
			}
			nodes := actual.GetRoutedInstallation().GetNodes()
			if actual.PlanHash != release.PlanHash || actual.GetRoutedInstallation().GetPhase() != phase || len(nodes) != 2 {
				t.Fatalf("staged Work reported the wrong aggregate: %s", body)
			}
			count := 0
			for _, node := range nodes {
				if node.GetPhase() == v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED &&
					node.GetConfirmedRevision() == release.Revision && len(node.GetObservedDigest()) == 64 {
					count++
				}
			}
			if count != installed {
				t.Fatalf("prepared stages expanded the installed scope: %s", body)
			}
		}
	}
	awaiting := v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_AWAITING_CONFIRMATION
	partial := v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_PARTIAL
	confirmed := v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED
	checkWork(awaiting, 0)
	writeServeTestJSON(t, input, routeStageAssignRequest{mixedLinuxScope, "linux", release})
	type assignmentResult struct {
		raw []byte
		err error
	}
	concurrent := make(chan assignmentResult, 2)
	for range 2 {
		go func() {
			raw, err := exec.CommandContext(ctx, "/tmp/switchyard", "assign-route-stages", "--config", operator, "--input", input).CombinedOutput()
			concurrent <- assignmentResult{raw, err}
		}()
	}
	a, b := <-concurrent, <-concurrent
	if a.err != nil || b.err != nil || !bytes.Equal(a.raw, b.raw) {
		t.Fatalf("concurrent exact assignment did not converge: %v (%s), %v (%s)", a.err, a.raw, b.err, b.raw)
	}
	linux, pf := assign(mixedLinuxScope, "linux"), assign(mixedPFScope, "opnsense")
	run("assign-route-stages", routeStageAssignRequest{mixedPFScope, "linux", release}, false)
	issue(pf, domain.PrepareReturn, "early-pf-return", 30, false)
	issue(pf, domain.ActivateIngress, "early-pf-active", 30, false)
	expiring := issue(linux, domain.PrepareEgress, "linux-expiring-egress", 3, true)
	late := sign(expiring, signers.linux)
	linuxReturn := issue(linux, domain.PrepareReturn, "linux-return", 60, true)
	linuxProtect := issue(linux, domain.ProtectIngress, "linux-protect", 60, true)
	if linuxReturn.Assignment != linuxProtect.Assignment || linuxReturn.Target.StepID == linuxProtect.Target.StepID {
		t.Fatal("independent prepares replaced the shared scope fence")
	}
	if retry := issue(linux, domain.ProtectIngress, linuxProtect.OperationID, 60, true); !retry.Equal(linuxProtect) {
		t.Fatal("stage retry changed the active attempt")
	}
	issue(linux, domain.ProtectIngress, linuxProtect.OperationID, 59, false)
	expiry, err := time.Parse(time.RFC3339Nano, expiring.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	waitServeTestWithin(t, ctx, nil, 6*time.Second, "the real unused stage permit to expire", func() bool {
		return !time.Now().Before(expiry)
	})
	claim(expiring, false)
	run("record-route-stage-receipt", late, false)
	linuxEgress := issue(linux, domain.PrepareEgress, "linux-renewed-egress", 60, true)
	if linuxEgress.AttemptFence != expiring.AttemptFence+1 || linuxEgress.Assignment != expiring.Assignment {
		t.Fatal("a stage renewal changed the scope fence or retained its old attempt")
	}
	complete(linuxEgress, signers.linux)
	linuxReturnReceipt := complete(linuxReturn, signers.linux)
	complete(linuxProtect, signers.linux)
	pfReturn := issue(pf, domain.PrepareReturn, "pf-return", 60, true)
	wrongSigner := sign(pfReturn, signers.linux)
	run("record-route-stage-receipt", wrongSigner, false)
	complete(pfReturn, signers.pf)
	complete(issue(pf, domain.PrepareEgress, "pf-egress", 60, true), signers.pf)
	complete(issue(pf, domain.ProtectIngress, "pf-protect", 60, true), signers.pf)
	checkWork(awaiting, 0)
	issue(linux, domain.ActivateIngress, "early-linux-active", 30, false)
	pfActive := issue(pf, domain.ActivateIngress, "pf-active", 60, true)
	complete(pfActive, signers.pf)
	checkWork(partial, 1)
	linuxActive := issue(linux, domain.ActivateIngress, "linux-active", 60, true)
	complete(linuxActive, signers.linux)
	checkWork(confirmed, 2)
	t.Logf("formal staged Work %s progressed from awaiting through one to two activation receipts only", release.PlanHash)

	encode := base64.RawURLEncoding.EncodeToString
	key := config.ETCD.Root + "/tenants/" + encode([]byte(mixedLinuxScope.TenantID)) + "/nodes/" + encode([]byte(mixedLinuxScope.NodeID)) +
		"/namespaces/" + encode([]byte(mixedLinuxScope.NamespaceID)) + "/route-stages/ready/" + encode([]byte(linuxReturn.Target.StepID))
	if _, err := intent.Delete(ctx, key); err != nil {
		t.Fatal(err)
	}
	claim(pfActive, false)
	issue(pf, domain.ActivateIngress, pfActive.OperationID, 60, false)
	run("record-route-stage-receipt", linuxReturnReceipt, true)
	read, err := intent.Get(ctx, key)
	if err != nil || len(read.Kvs) != 0 {
		t.Fatalf("exact historical replay restored withdrawn readiness: %v", err)
	}
	checkWork(confirmed, 2)
	t.Log("the real control plane refused claims on a broken transitive chain and historical replay could not restore withdrawn readiness")
}
