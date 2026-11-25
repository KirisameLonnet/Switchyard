//go:build switchyard_isolated_test && linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/agent"
	"switchyard/internal/domain"
	"switchyard/internal/platform/linuxnft"
)

const wireGuardLiveServeMode = "serve-wireguard-node"
const wireGuardIntervalServeMode = "serve-wireguard-interval-node"
const wireGuardChoiceServeMode = "serve-wireguard-choice-node"
const wireGuardGuestCredentials = "/tmp/wg-node-client"

var wireGuardChoiceStages = [...]struct {
	name, operation string
	leases          []string
}{
	{"standby", "wireguard-standby", []string{"wg-egress", "wg-standby"}},
	{"blocked", "wireguard-blocked", []string{"wg-egress", "wg-standby"}},
	{"return", "wireguard-return", []string{"wg-egress"}},
}

func wireGuardServeMode(mode string) bool {
	return mode == "serve-wireguard-release" || wireGuardLiveMode(mode)
}

func wireGuardLiveMode(mode string) bool {
	return mode == wireGuardLiveServeMode || wireGuardRangeMode(mode)
}

func wireGuardRangeMode(mode string) bool {
	return mode == wireGuardIntervalServeMode || mode == wireGuardChoiceServeMode
}

func stageWireGuardGuest(t *testing.T, ctx context.Context, dir string, seed []byte) {
	t.Helper()
	if err := os.Mkdir(wireGuardGuestCredentials, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"intent-node.pem", "intent-node-key.pem", "recovery-node.pem", "recovery-node-key.pem"} {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		writeServeTestFile(t, filepath.Join(wireGuardGuestCredentials, name), raw)
		clear(raw)
	}
	writeServeTestFile(t, filepath.Join(wireGuardGuestCredentials, "routed-signing.seed"), seed)
	writeServeTestFile(t, "/tmp/wg-client-ready", []byte("ready\n"))
	inputs := readFrozenWireGuardInputs(t, ctx, "/tmp/wg-native-inputs.json")
	for source, destination := range map[string]string{"intent": "intent", "inventory": "inventory", "capabilities": "capabilities", "rule-sources": "sources"} {
		writeServeTestFile(t, "/tmp/route-"+destination+".json", inputs[source])
	}
}

func readFrozenWireGuardInputs(t *testing.T, ctx context.Context, envelopePath string) map[string][]byte {
	t.Helper()
	waitServeTestWithin(t, ctx, nil, 110*time.Second, "signed guest frozen WireGuard observations", func() bool {
		_, err := os.Stat(envelopePath)
		return err == nil
	})
	var inputs map[string][]byte
	raw, err := os.ReadFile(envelopePath)
	if err != nil || json.Unmarshal(raw, &inputs) != nil || len(inputs) != 4 {
		t.Fatal("the signed guest did not export its four frozen inputs")
	}
	for _, source := range []string{"intent", "inventory", "capabilities", "rule-sources"} {
		if !json.Valid(inputs[source]) {
			t.Fatalf("guest input %s is missing or invalid", source)
		}
	}
	return inputs
}

func verifyWireGuardGuestInstallation(t *testing.T, ctx context.Context, dir, operator string, config serveConfig,
	intent *clientv3.Client, first, second *http.Client, assigned etcd.RoutedAssignment, request etcd.RoutedPlanRequest,
	inputs domain.CompilationInputs, policy []byte, mode string, issue func(domain.RoutedPlanPermit, bool),
) {
	t.Helper()
	var scope struct {
		Device, Inode uint64
		NFTPath       string
	}
	raw, err := os.ReadFile("/tmp/wg-native-scope.json")
	if err != nil || json.Unmarshal(raw, &scope) != nil || scope.Device == 0 || scope.Inode == 0 ||
		!filepath.IsAbs(scope.NFTPath) {
		t.Fatal("the live WireGuard namespace or nft path is missing")
	}
	server := blockAuthorityConfig{Intent: config.ETCD, Recovery: config.Recovery}
	for label, authority := range map[string]*serveETCD{"intent": &server.Intent, "recovery": &server.Recovery.ETCD} {
		if len(authority.Endpoints) != 1 {
			t.Fatal("each authority must use a dedicated loopback listener")
		}
		endpoint, err := url.Parse(authority.Endpoints[0])
		if err != nil || endpoint.Hostname() != "127.0.0.1" {
			t.Fatal("the live guest must reach the isolated loopback network")
		}
		endpoint.Host = net.JoinHostPort("10.0.2.2", endpoint.Port())
		authority.Endpoints = []string{endpoint.String()}
		authority.CertFile = "/run/wg-client/" + label + "-node.pem"
		authority.KeyFile = "/run/wg-client/" + label + "-node-key.pem"
	}
	program := assigned.Artifact.Plan.Program
	lease := func(chain domain.LinuxRouteChain, hook string, priority int) linuxnft.BlockLease {
		return linuxnft.BlockLease{TenantID: request.TenantID, NodeID: request.NodeID, Namespace: request.NamespaceID,
			Device: scope.Device, Inode: scope.Inode, LeaseID: chain.LeaseID, Table: chain.Table, Chain: chain.Chain,
			HookChain: hook, Priority: priority}
	}
	node := nodeRoutedPreparationConfig{
		nodeRoutedPlanConfig: nodeRoutedPlanConfig{Authority: server, Request: request},
		RoutedExecutor: agent.RoutedExecutor{NFTPath: scope.NFTPath, ReturnTable: 254, JournalDirectory: "/run/wg-journal",
			Leases: linuxnft.RoutedLease{Prerouting: lease(program.Prerouting, "pre", -150), Forwarding: lease(program.Forwarding, "guard", 0)}},
	}
	checkWork := func(client *http.Client, p domain.RoutedPlanPermit, phase v1.RoutedInstallationPhase, confirmed uint64) {
		t.Helper()
		path := "/v1/commit-work?tenantId=" + p.TenantID + "&resourceId=" + p.ReleaseResourceID + "&workId=" + p.ReleaseWorkID
		code, raw := serveTestRequest(t, ctx, client, http.MethodGet, path, nil, false)
		var work v1.GetCommitWorkResponse
		if code != http.StatusOK || protojson.Unmarshal(raw, &work) != nil || work.PlanHash != p.PlanHash ||
			work.ArtifactDigest != p.ArtifactDigest || work.WorkId != p.ReleaseWorkID {
			t.Fatalf("unexpected live WireGuard work response: HTTP %d, %s", code, raw)
		}
		state := work.GetRoutedInstallation()
		if state.GetPhase() != phase || state.GetDesiredRevision() != p.TargetRevision || len(state.GetNodes()) != 1 {
			t.Fatalf("unexpected live WireGuard installation status: %s", state)
		}
		result := state.Nodes[0]
		if result.NodeId != p.NodeID || result.NamespaceId != p.NamespaceID || result.Phase != phase ||
			result.ConfirmedRevision != confirmed || (confirmed != 0 && len(result.ObservedDigest) != 64) ||
			(confirmed == 0 && result.ObservedDigest != "") {
			t.Fatalf("unexpected live WireGuard scope status: %s", result)
		}
	}
	checkWork(first, assigned.Permit, v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_AWAITING_CONFIRMATION, 0)
	foreign := node
	foreign.Request.NamespaceID = "foreign-wireguard"
	writeServeTestJSON(t, "/tmp/wg-native-wrong-scope.json", foreign)
	writeServeTestJSON(t, "/tmp/wg-native-config.json", node)
	const receiptPath = "/tmp/wg-native-receipt.json"
	waitServeTestWithin(t, ctx, nil, 42*time.Second, "signed guest's native WireGuard receipt and fault recovery", func() bool {
		_, err := os.Stat(receiptPath)
		return err == nil
	})
	proof := readServeTestRoutedReceipt(t, receiptPath, 1)
	if !reflect.DeepEqual(proof.Installation.Permit, assigned.Permit) {
		t.Fatal("the live guest signed a different permit")
	}
	tampered := proof
	tampered.Installation.Permit.TenantID = "tenant-b"
	checkRecordedRoutedReceipt(t, ctx, dir, operator, tampered, false)
	checkWork(second, assigned.Permit, v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_AWAITING_CONFIRMATION, 0)
	discarded := exec.CommandContext(ctx, "/tmp/switchyard", "record-routed-receipt", "--config", operator, "--receipt", receiptPath)
	discarded.Stdout, discarded.Stderr = io.Discard, os.Stderr
	if err := discarded.Run(); err != nil {
		t.Fatalf("center did not durably confirm the live guest: %v", err)
	}
	revision := checkRoutedReceiptWatermark(t, ctx, config, intent, proof, true)
	checkRecordedRoutedReceipt(t, ctx, dir, operator, proof, true)
	if checkRoutedReceiptWatermark(t, ctx, config, intent, proof, true) != revision {
		t.Fatal("retry after the lost center response rewrote the receipt")
	}
	for _, replica := range []*http.Client{first, second} {
		checkWork(replica, assigned.Permit, v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED, 1)
	}
	t.Logf("both served replicas confirmed Work %s for the live signed guest with exact PlanHash %s; replay kept the original watermark", assigned.Permit.ReleaseWorkID, assigned.Permit.PlanHash)
	if mode != wireGuardChoiceServeMode {
		return
	}
	previous := assigned.Permit
	for _, stage := range wireGuardChoiceStages {
		prefix := "/tmp/wg-choose-" + stage.name
		input := readFrozenWireGuardInputs(t, ctx, prefix+"-inputs.json")
		if !bytes.Equal(input["intent"], policy) || !bytes.Equal(input["rule-sources"], inputs.Sources.Content) {
			t.Fatal("the guest changed the frozen intent or rule sources during the native transition")
		}
		inputs.Generation++
		for name, snapshot := range map[string]*domain.Snapshot{"inventory": &inputs.Inventory, "capabilities": &inputs.Capabilities} {
			snapshot.Content = input[name]
			snapshot.Digest = serveTestDigest(snapshot.Content)
		}
		registerServeCompilationInputs(t, ctx, dir, config, inputs)
		next := publishRoutedVersion(t, ctx, first, second, inputs, policy, previous, stage.operation)
		next.Leases.Egresses = stage.leases
		if stage.name == "standby" {
			missing := next
			missing.Leases.Egresses = []string{"wg-standby"}
			issue(missing, false)
		}
		issue(next, true)
		node.Request.OperationID, node.Request.NodeFence = next.OperationID, next.NodeFence
		node.Request.ExpectedCurrentRevision, node.Request.Leases = next.ExpectedCurrentRevision, next.Leases
		writeServeTestJSON(t, prefix+"-config.json", node)
		path := prefix + "-receipt.json"
		waitServeTestWithin(t, ctx, nil, 35*time.Second, "native WireGuard choice "+stage.name, func() bool {
			_, err := os.Stat(path)
			return err == nil
		})
		proof := readServeTestRoutedReceipt(t, path, next.TargetRevision)
		if !reflect.DeepEqual(proof.Installation.Permit, next) {
			t.Fatal("the native revision signed a different WireGuard standby permit")
		}
		checkRecordedRoutedReceipt(t, ctx, dir, operator, proof, true)
		checkRoutedReceiptWatermark(t, ctx, config, intent, proof, true)
		for _, replica := range []*http.Client{first, second} {
			checkWork(replica, next, v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED, next.TargetRevision)
		}
		t.Logf("both replicas confirmed native WireGuard %s revision %d with PlanHash %s", stage.name, next.TargetRevision, next.PlanHash)
		previous = next
	}
}
