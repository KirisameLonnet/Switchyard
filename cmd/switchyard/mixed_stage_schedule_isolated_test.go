//go:build switchyard_isolated_test && linux

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func verifyMixedStageSchedule(t *testing.T, ctx context.Context, dir string, config serveConfig, intent *clientv3.Client,
	first, second *http.Client, signers mixedReleaseSigners, hash, query string, nodes mixedStageNodeClients,
	replicas routedSchedulingReplicas,
	inputs domain.CompilationInputs, candidate []byte,
) {
	t.Helper()
	type pendingStep struct {
		Permit   domain.RouteStagePermit `json:"permit"`
		revision int64
	}
	encoded := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	prefix := func(scope domain.NodeRecoveryScope) string {
		return config.ETCD.Root + "/tenants/" + encoded(scope.TenantID) + "/nodes/" + encoded(scope.NodeID) +
			"/namespaces/" + encoded(scope.NamespaceID) + "/route-stages/"
	}
	current := func(scope domain.NodeRecoveryScope, stage domain.NativeStage) pendingStep {
		t.Helper()
		root := prefix(scope) + "current/"
		rows, err := intent.Get(ctx, root, clientv3.WithPrefix(), clientv3.WithLimit(5))
		if err != nil || len(rows.Kvs) > 4 {
			t.Fatalf("unexpected current stage set: %v", err)
		}
		for _, row := range rows.Kvs {
			var record pendingStep
			p := &record.Permit
			if json.Unmarshal(row.Value, &record) != nil || !p.Valid() || p.Target.Scope != scope ||
				p.Assignment.Release.PlanHash != hash || string(row.Key) != root+encoded(p.Target.StepID) || row.Version != 1 {
				t.Fatal("coordinator persisted an invalid or duplicate operation")
			}
			if p.Target.Stage == stage {
				record.revision = row.ModRevision
				return record
			}
		}
		return pendingStep{}
	}
	wait := func(scope domain.NodeRecoveryScope, stage domain.NativeStage) pendingStep {
		t.Helper()
		var step pendingStep
		waitServeTestWithin(t, ctx, nil, 12*time.Second, "the formal coordinator to issue "+string(stage)+" for "+scope.NodeID, func() bool {
			step = current(scope, stage)
			return step.revision != 0
		})
		if step.Permit.Assignment.Fence != 1 || step.Permit.AttemptFence != 1 || !strings.HasPrefix(step.Permit.OperationID, "stage-auto-") {
			t.Fatal("expected one automatic operation on the first namespace fence")
		}
		return step
	}
	checkDiscovery := func(machine v1.RoutedReceiptServiceClient, p domain.RouteStagePermit, recorded bool) {
		t.Helper()
		reply, err := machine.CurrentRouteStage(ctx, &v1.CurrentRouteStageRequest{Stage: string(p.Target.Stage)})
		if err != nil || string(reply.Permit) != testJSON(t, p) || reply.Recorded != recorded {
			t.Fatalf("stage discovery did not return exactly the scoped permit with recorded=%t: %v", recorded, err)
		}
	}
	record := func(step pendingStep, signer ed25519.PrivateKey, replica int) int64 {
		t.Helper()
		p := step.Permit
		machine := nodes.authorized[p.Target.Scope][replica]
		checkDiscovery(machine, p, false)
		claimed, err := machine.ClaimRouteStage(ctx, &v1.ClaimRouteStageRequest{Permit: []byte(testJSON(t, p))})
		if err != nil {
			t.Fatalf("formal mTLS claim of scheduled %s: %v", p.Target.Stage, err)
		}
		if _, _, err := compiler.VerifyStagedRoutePermit(claimed.Artifact, p, time.Now()); err != nil {
			t.Fatal(err)
		}
		signed, err := domain.SignRouteStageReceipt(domain.RouteStageReceipt{SchemaVersion: domain.RouteStageReceiptVersion,
			Permit: p, ObservedAt: time.Now().UTC().Format(time.RFC3339Nano),
			ObservationDigest: serveTestDigest([]byte("scheduled-observation:" + p.Target.StepID)),
			JournalDigest:     serveTestDigest([]byte("scheduled-journal:" + p.OperationID))}, signer)
		if err != nil {
			t.Fatal(err)
		}
		request := &v1.RecordRouteStageReceiptRequest{SignedReceipt: []byte(testJSON(t, signed))}
		if _, err := machine.RecordRouteStageReceipt(ctx, request); err != nil {
			t.Fatalf("formal mTLS receipt for scheduled %s: %v", p.Target.Stage, err)
		}
		if _, err := nodes.authorized[p.Target.Scope][1-replica].RecordRouteStageReceipt(ctx, request); err != nil {
			t.Fatalf("peer mTLS replay for scheduled %s: %v", p.Target.Stage, err)
		}
		checkDiscovery(nodes.authorized[p.Target.Scope][1-replica], p, true)
		proof, err := intent.Get(ctx, prefix(p.Target.Scope)+"receipts/"+encoded(p.OperationID))
		if err != nil || len(proof.Kvs) != 1 || proof.Kvs[0].Version != 1 || proof.Kvs[0].CreateRevision <= step.revision {
			t.Fatalf("scheduled stage receipt was not persisted exactly once: %v", err)
		}
		return proof.Kvs[0].CreateRevision
	}
	checkWork := func(phase v1.RoutedInstallationPhase) {
		t.Helper()
		for _, browser := range []*http.Client{first, second} {
			code, raw := serveTestRequest(t, ctx, browser, http.MethodGet, "/v1/commit-work"+query, nil, false)
			var work v1.GetCommitWorkResponse
			if code != http.StatusOK || protojson.Unmarshal(raw, &work) != nil || work.PlanHash != hash || work.GetRoutedInstallation().GetPhase() != phase {
				t.Fatalf("scheduled Work did not reach %s: %d %s", phase, code, raw)
			}
		}
	}
	linuxReturn := wait(mixedLinuxScope, domain.PrepareReturn)
	request := &v1.CurrentRouteStageRequest{Stage: string(domain.PrepareReturn)}
	if _, err := nodes.bystander.CurrentRouteStage(ctx, request); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("undeclared certificate discovered a route stage: %v", err)
	}
	if _, err := nodes.authorized[mixedLinuxScope][0].CurrentRouteStage(ctx,
		&v1.CurrentRouteStageRequest{Stage: "unsupported"}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("unknown stage discovery returned %v", err)
	}
	if _, err := nodes.authorized[mixedPFScope][0].CurrentRouteStage(ctx, request); status.Code(err) != codes.NotFound {
		t.Fatalf("the PF node should be waiting for its distinct return permit: %v", err)
	}
	if current(mixedPFScope, domain.PrepareReturn).revision != 0 || current(mixedLinuxScope, domain.ActivateIngress).revision != 0 {
		t.Fatal("the coordinator authorized a stage before its native prerequisites")
	}
	checkWork(v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_AWAITING_CONFIRMATION)
	for _, replica := range replicas.processes {
		if err := replica.Process.Kill(); err != nil {
			t.Fatal(err)
		}
	}
	for _, replica := range replicas.processes {
		select {
		case <-replica.done:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	for i := range replicas.configs {
		replicas.processes[i] = startServeTestReplica(t, ctx, dir, replicas.configs[i], replicas.addresses[i])
	}
	restarted := wait(mixedLinuxScope, domain.PrepareReturn)
	if !restarted.Permit.Equal(linuxReturn.Permit) || restarted.revision != linuxReturn.revision {
		t.Fatal("restarting both coordinators replaced the still current attempt")
	}
	for _, stage := range []domain.NativeStage{domain.PrepareEgress, domain.ProtectIngress} {
		record(wait(mixedLinuxScope, stage), signers.linux, 0)
	}
	linuxReturnRevision := record(linuxReturn, signers.linux, 1)
	pfReturn := wait(mixedPFScope, domain.PrepareReturn)
	if pfReturn.revision <= linuxReturnRevision {
		t.Fatal("PF return precedes its Linux prerequisite receipt")
	}
	record(pfReturn, signers.pf, 0)
	for _, stage := range []domain.NativeStage{domain.PrepareEgress, domain.ProtectIngress} {
		record(wait(mixedPFScope, stage), signers.pf, 1)
	}
	checkWork(v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_AWAITING_CONFIRMATION)
	if current(mixedLinuxScope, domain.ActivateIngress).revision != 0 {
		t.Fatal("Linux activation was issued while downstream was only prepared")
	}
	pfActivation := record(wait(mixedPFScope, domain.ActivateIngress), signers.pf, 0)
	linuxActivation := wait(mixedLinuxScope, domain.ActivateIngress)
	if linuxActivation.revision <= pfActivation {
		t.Fatal("Linux activation precedes the actual signed downstream activation")
	}
	checkWork(v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_PARTIAL)
	record(linuxActivation, signers.linux, 1)
	checkWork(v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED)
	for _, scope := range []domain.NodeRecoveryScope{mixedLinuxScope, mixedPFScope} {
		operations, err := intent.Get(ctx, prefix(scope)+"operations/", clientv3.WithPrefix(), clientv3.WithCountOnly())
		if err != nil || operations.Count != 4 {
			t.Fatalf("competing and restarted replicas did not converge on four exact stage operations: %v", err)
		}
	}
	if mode := os.Getenv("SWITCHYARD_SERVE_TEST_MODE"); mode == mixedRouteRecoveryMode || mode == mixedTakeoverMode {
		verifyMixedRouteRecoveryRound(t, ctx, dir, config, intent, signers, nodes, linuxActivation.Permit, first, second, replicas, inputs, candidate)
		return
	}
	if _, err := intent.Delete(ctx, prefix(mixedLinuxScope)+"ready/"+encoded(linuxReturn.Permit.Target.StepID)); err != nil {
		t.Fatal(err)
	}
	if _, err := nodes.authorized[mixedLinuxScope][0].ClaimRouteStage(ctx,
		&v1.ClaimRouteStageRequest{Permit: []byte(testJSON(t, linuxActivation.Permit))}); status.Code(err) != codes.Unavailable {
		t.Fatalf("continuing with a withdrawn transitive proof returned %v", err)
	}
	checkWork(v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED)
	t.Logf("both formal coordinators auto-issued one attempt per stage, survived process replacement, and fenced the serial mixed activation for %s", hash)
	verifyMixedStageRevisions(t, ctx, dir, config, intent, first, second, signers, nodes, inputs, candidate, linuxActivation.Permit.Assignment.Release)
}
