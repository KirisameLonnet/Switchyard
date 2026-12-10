//go:build linux && switchyard_isolated_test

package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/linuxnft"
)

// TestIsolatedOfflineRestore exercises the boot-time path against a real
// private network namespace: a confirmed activation is written to the node
// journal, the native chains are wiped to simulate a reboot, and the restore
// must reproduce the exact signed rules. It then tampers with the journal and
// proves the node refuses and stays fail-closed.
func TestIsolatedOfflineRestore(t *testing.T) {
	work := os.Getenv("SWITCHYARD_OFFLINE_RESTORE_WORK")
	if work == "" {
		t.Skip("run internal/integration/linux/test_offline_restore_isolated.sh")
	}
	if os.Geteuid() != 0 {
		t.Fatal("isolated mapped root required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	nftPath, err := exec.LookPath("nft")
	if err != nil {
		t.Fatal(err)
	}
	ipPath, err := exec.LookPath("ip")
	if err != nil {
		t.Fatal(err)
	}
	run := func(name string, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(ctx, name, args...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v: %s %v", name, args, out, err)
		}
		return out
	}
	nft := func(input string, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(ctx, nftPath, args...)
		cmd.Stdin = strings.NewReader(input)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("nft %v: %s %v", args, out, err)
		}
		return out
	}
	chainDigest := func(name string) string {
		raw := nft("", "-j", "list", "chain", "inet", "offline_test", name)
		sum := sha256.Sum256(raw)
		return hex.EncodeToString(sum[:])
	}
	chainContent := func(name string) []byte {
		raw := nft("", "-j", "list", "chain", "inet", "offline_test", name)
		var parsed map[string]any
		if err := json.Unmarshal(raw, &parsed); err != nil {
			t.Fatal(err)
		}
		stripHandles(parsed)
		out, err := json.Marshal(parsed)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	createBase := func() {
		nft(`table inet offline_test {
  chain pre_hook { type filter hook prerouting priority -150; policy accept; jump classify; }
  chain forward_hook { type filter hook forward priority 0; policy accept; jump guard; }
  chain classify { comment "switchyard:classified"; }
  chain guard { comment "switchyard:guarded"; }
}`, "-f", "-")
	}
	createBase()
	run(ipPath, "link", "add", "lan", "type", "veth", "peer", "name", "lanp")
	run(ipPath, "link", "add", "wan", "type", "veth", "peer", "name", "wanp")
	for _, link := range []string{"lan", "lanp", "wan", "wanp"} {
		run(ipPath, "link", "set", link, "up")
	}
	run(ipPath, "addr", "add", "192.0.2.1/24", "dev", "lan")
	run(ipPath, "addr", "add", "198.51.100.2/24", "dev", "wan")
	run(ipPath, "-4", "rule", "add", "priority", "80", "fwmark", "0x1/0xff", "table", "10001")
	run(ipPath, "-4", "rule", "add", "priority", "81", "fwmark", "0x1/0xff", "type", "unreachable")
	run(ipPath, "-4", "route", "add", "default", "via", "198.51.100.1", "dev", "wan", "table", "10001", "proto", "bird")
	run(ipPath, "-4", "route", "add", "203.0.113.0/24", "via", "198.51.100.1", "dev", "wan")

	scope := domain.NodeRecoveryScope{TenantID: "tenant-a", NodeID: "router", NamespaceID: "root"}
	tenant := scope.TenantID
	var stat unix.Stat_t
	if err := unix.Stat("/proc/thread-self/ns/net", &stat); err != nil {
		t.Fatal(err)
	}
	leases := linuxnft.RoutedLease{
		Prerouting: linuxnft.BlockLease{TenantID: tenant, NodeID: scope.NodeID, Namespace: scope.NamespaceID,
			Device: uint64(stat.Dev), Inode: stat.Ino, LeaseID: "classified", Table: "offline_test", Chain: "classify",
			HookChain: "pre_hook", Priority: -150},
		Forwarding: linuxnft.BlockLease{TenantID: tenant, NodeID: scope.NodeID, Namespace: scope.NamespaceID,
			Device: uint64(stat.Dev), Inode: stat.Ino, LeaseID: "guarded", Table: "offline_test", Chain: "guard",
			HookChain: "forward_hook", Priority: 0},
	}
	journalDirectory := filepath.Join(work, "journal")
	if err := os.Mkdir(journalDirectory, 0700); err != nil && !os.IsExist(err) {
		t.Fatal(err)
	}
	executor := RoutedExecutor{JournalDirectory: journalDirectory, NFTPath: nftPath, Leases: leases, ReturnTable: 254}
	program, projection, artifact, operation, planHash := compileOfflineRestoreFixture(t, ctx, scope, chainDigest("classify"), chainDigest("guard"), nftPath)

	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	record := installOfflineRestoreFixture(t, ctx, executor, scope, key, program, projection, artifact, operation, planHash)
	if err := writeOfflineRestoreJournal(t, executor, record); err != nil {
		t.Fatal(err)
	}
	before := map[string][]byte{"classify": chainContent("classify"), "guard": chainContent("guard")}

	// A reboot recreates the native base chains and removes every rule.
	nft("", "delete", "table", "inet", "offline_test")
	createBase()
	result, err := executor.RestoreLinuxOfflineActivation(ctx, scope, key)
	if err != nil || result.State != "restored" || !result.OfflineRestore {
		t.Fatalf("offline restore after reboot: %+v %v", result, err)
	}
	for _, name := range []string{"classify", "guard"} {
		if !bytes.Equal(before[name], chainContent(name)) {
			t.Fatalf("%s rules after offline restore differ from the confirmed pre-reboot rules", name)
		}
	}
	if _, err := linuxnft.ObserveRoutedActivation(ctx, nftPath, tenant, leases, program, record.Intent.BatchID); err != nil {
		t.Fatalf("restored activation is not natively readable: %v", err)
	}
	marker, found := executor.OfflineRestoreMarker(scope, key)
	if !found || marker.Permit.OperationID != record.Intent.Permit.OperationID || marker.ReceiptDigest == "" {
		t.Fatalf("offline restore marker was not persisted: %+v %v", marker, found)
	}
	// The normal post-recovery reconciliation must accept the restored
	// native state even though the kernel handles changed across reboot.
	observation, err := executor.RefreshLinuxRouteActivation(ctx, record.Intent.Permit, key,
		func(context.Context, domain.SignedRouteStageReceipt) ([]byte, error) {
			return record.Intent.Projection, nil
		})
	if err != nil || observation.Observation.OperationID != record.Intent.Permit.OperationID {
		t.Fatalf("post-recovery activation reconciliation failed: %+v %v", observation, err)
	}

	// Tamper with the stored artifact projection. The node signature covers
	// the exact bytes, so the restore must refuse and leave a fail-closed
	// drop instead of the confirmed classifier.
	valid := record
	record.Intent.Projection = []byte(`{"tampered":true}`)
	if err := writeOfflineRestoreJournal(t, executor, record); err != nil {
		t.Fatal(err)
	}
	nft("", "delete", "table", "inet", "offline_test")
	createBase()
	refused, err := executor.RestoreLinuxOfflineActivation(ctx, scope, key)
	if err == nil || refused.State != "refused" || !refused.FailClosed {
		t.Fatalf("tampered journal was not refused fail-closed: %+v %v", refused, err)
	}
	cleared, err := linuxnft.ClearRoutedFailClosed(ctx, nftPath, leases)
	if err != nil || !cleared {
		t.Fatalf("tamper refusal did not install the exact fail-closed guard: %v %v", cleared, err)
	}
	if empty, err := linuxnft.RoutedChainsEmpty(ctx, nftPath, leases); err != nil || !empty {
		t.Fatalf("clearing the fail-closed guard left foreign rules: %v %v", empty, err)
	}

	// A later boot with an intact journal must recover from the guard and
	// reinstall the confirmed rules again.
	if err := writeOfflineRestoreJournal(t, executor, valid); err != nil {
		t.Fatal(err)
	}
	result, err = executor.RestoreLinuxOfflineActivation(ctx, scope, key)
	if err != nil || result.State != "restored" {
		t.Fatalf("restore after the guard was cleared: %+v %v", result, err)
	}
	for _, name := range []string{"classify", "guard"} {
		if !bytes.Equal(before[name], chainContent(name)) {
			t.Fatalf("%s rules did not return after the guard was cleared", name)
		}
	}
}

// TestIsolatedOfflineRestoreReplaysConfirmedProtectChange proves the boot
// restore reproduces a confirmed protect guard change, not just the base
// activation: after a reboot the managed sources stay blocked and the
// classifier stays empty, exactly as before the reboot.
func TestIsolatedOfflineRestoreReplaysConfirmedProtectChange(t *testing.T) {
	work := os.Getenv("SWITCHYARD_OFFLINE_RESTORE_WORK")
	if work == "" {
		t.Skip("run internal/integration/linux/test_offline_restore_isolated.sh")
	}
	if os.Geteuid() != 0 {
		t.Fatal("isolated mapped root required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	nftPath, err := exec.LookPath("nft")
	if err != nil {
		t.Fatal(err)
	}
	ipPath, err := exec.LookPath("ip")
	if err != nil {
		t.Fatal(err)
	}
	run := func(name string, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(ctx, name, args...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v: %s %v", name, args, out, err)
		}
		return out
	}
	nft := func(input string, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(ctx, nftPath, args...)
		cmd.Stdin = strings.NewReader(input)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("nft %v: %s %v", args, out, err)
		}
		return out
	}
	chainDigest := func(name string) string {
		raw := nft("", "-j", "list", "chain", "inet", "offline_test", name)
		sum := sha256.Sum256(raw)
		return hex.EncodeToString(sum[:])
	}
	chainContent := func(name string) []byte {
		raw := nft("", "-j", "list", "chain", "inet", "offline_test", name)
		var parsed map[string]any
		if err := json.Unmarshal(raw, &parsed); err != nil {
			t.Fatal(err)
		}
		stripHandles(parsed)
		out, err := json.Marshal(parsed)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	createBase := func() {
		nft(`table inet offline_test {
  chain pre_hook { type filter hook prerouting priority -150; policy accept; jump classify; }
  chain forward_hook { type filter hook forward priority 0; policy accept; jump guard; }
  chain classify { comment "switchyard:classified"; }
  chain guard { comment "switchyard:guarded"; }
}`, "-f", "-")
	}
	createBase()
	run(ipPath, "link", "add", "lan", "type", "veth", "peer", "name", "lanp")
	run(ipPath, "link", "add", "wan", "type", "veth", "peer", "name", "wanp")
	for _, link := range []string{"lan", "lanp", "wan", "wanp"} {
		run(ipPath, "link", "set", link, "up")
	}
	run(ipPath, "addr", "add", "192.0.2.1/24", "dev", "lan")
	run(ipPath, "addr", "add", "198.51.100.2/24", "dev", "wan")
	run(ipPath, "-4", "rule", "add", "priority", "80", "fwmark", "0x1/0xff", "table", "10001")
	run(ipPath, "-4", "rule", "add", "priority", "81", "fwmark", "0x1/0xff", "type", "unreachable")
	run(ipPath, "-4", "route", "add", "default", "via", "198.51.100.1", "dev", "wan", "table", "10001", "proto", "bird")
	run(ipPath, "-4", "route", "add", "203.0.113.0/24", "via", "198.51.100.1", "dev", "wan")

	scope := domain.NodeRecoveryScope{TenantID: "tenant-a", NodeID: "router", NamespaceID: "root"}
	tenant := scope.TenantID
	var stat unix.Stat_t
	if err := unix.Stat("/proc/thread-self/ns/net", &stat); err != nil {
		t.Fatal(err)
	}
	leases := linuxnft.RoutedLease{
		Prerouting: linuxnft.BlockLease{TenantID: tenant, NodeID: scope.NodeID, Namespace: scope.NamespaceID,
			Device: uint64(stat.Dev), Inode: stat.Ino, LeaseID: "classified", Table: "offline_test", Chain: "classify",
			HookChain: "pre_hook", Priority: -150},
		Forwarding: linuxnft.BlockLease{TenantID: tenant, NodeID: scope.NodeID, Namespace: scope.NamespaceID,
			Device: uint64(stat.Dev), Inode: stat.Ino, LeaseID: "guarded", Table: "offline_test", Chain: "guard",
			HookChain: "forward_hook", Priority: 0},
	}
	journalDirectory := filepath.Join(work, "journal-protect")
	if err := os.Mkdir(journalDirectory, 0700); err != nil && !os.IsExist(err) {
		t.Fatal(err)
	}
	executor := RoutedExecutor{JournalDirectory: journalDirectory, NFTPath: nftPath, Leases: leases, ReturnTable: 254}
	program, projection, artifact, operation, planHash := compileOfflineRestoreFixture(t, ctx, scope, chainDigest("classify"), chainDigest("guard"), nftPath)
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	record := installOfflineRestoreFixture(t, ctx, executor, scope, key, program, projection, artifact, operation, planHash)
	if err := writeOfflineRestoreJournal(t, executor, record); err != nil {
		t.Fatal(err)
	}

	// Apply one confirmed protect change and persist its signed checkpoint,
	// exactly as ChangeLinuxRouteGuard would after the control plane confirms.
	writeOfflineProtectFixture(t, ctx, executor, record, program, key)
	before := map[string][]byte{"classify": chainContent("classify"), "guard": chainContent("guard")}
	if len(before["classify"]) == 0 {
		t.Fatal("protect change did not produce a readable classifier readback")
	}
	// A protect change intentionally holds the activation, so the ordinary
	// reconciliation reports a dependency-held conflict. Record that exact
	// outcome to require the same verdict after the reboot.
	preReboot, preErr := executor.RefreshLinuxRouteActivation(ctx, record.Intent.Permit, key,
		func(context.Context, domain.SignedRouteStageReceipt) ([]byte, error) {
			return record.Intent.Projection, nil
		})
	var preConflict *ObservedRouteStageConflict
	if preErr == nil || !errors.As(preErr, &preConflict) || preConflict.Proof.Observation.Reason != domain.RoutedConflictDependency {
		t.Fatalf("pre-reboot protect reconciliation is not the expected dependency hold: %+v %v", preReboot, preErr)
	}

	nft("", "delete", "table", "inet", "offline_test")
	createBase()
	result, err := executor.RestoreLinuxOfflineActivation(ctx, scope, key)
	if err != nil || result.State != "restored" || result.GuardAction != "protect" || result.GuardChangeFence == 0 {
		t.Fatalf("offline restore did not replay the confirmed protect change: %+v %v", result, err)
	}
	for _, name := range []string{"classify", "guard"} {
		if !bytes.Equal(before[name], chainContent(name)) {
			t.Fatalf("%s rules after offline restore differ from the confirmed protect state", name)
		}
	}
	marker, found := executor.OfflineRestoreMarker(scope, key)
	if !found || marker.GuardAction != "protect" || marker.GuardFence == 0 || marker.GuardDigest != result.GuardDigest {
		t.Fatalf("offline restore marker lost the replayed guard change: %+v %v", marker, found)
	}
	// A second boot-time run must recognise the replayed protect state and
	// report it as already installed, not as drift or a fresh rewrite.
	repeated, err := executor.RestoreLinuxOfflineActivation(ctx, scope, key)
	if err != nil || repeated.State != "already-installed" || repeated.GuardAction != "protect" {
		t.Fatalf("repeated restore did not recognise the replayed protect state: %+v %v", repeated, err)
	}
	postReboot, postErr := executor.RefreshLinuxRouteActivation(ctx, record.Intent.Permit, key,
		func(context.Context, domain.SignedRouteStageReceipt) ([]byte, error) {
			return record.Intent.Projection, nil
		})
	var postConflict *ObservedRouteStageConflict
	if postErr == nil || !errors.As(postErr, &postConflict) ||
		postConflict.Proof.Observation.Reason != preConflict.Proof.Observation.Reason ||
		postConflict.Proof.Observation.NativeDigest == "" {
		t.Fatalf("post-recovery reconciliation differs from the pre-reboot protect verdict: %+v %v", postReboot, postErr)
	}
}

// writeOfflineProtectFixture performs one native protect transition and
// writes the signed guard-change checkpoint with its signed result.
func writeOfflineProtectFixture(t *testing.T, ctx context.Context, executor RoutedExecutor, activation linuxActivationRecord,
	program domain.LinuxRoutedProgram, key ed25519.PrivateKey,
) {
	t.Helper()
	toBatch := randomHex(t)
	current, err := linuxnft.ObserveRoutedActivation(ctx, executor.NFTPath, activation.Intent.Permit.Target.Scope.TenantID,
		executor.Leases, program, activation.Intent.BatchID)
	if err != nil || !current.Prerouting.Installed || !current.Forwarding.Installed {
		t.Fatalf("pre-protect activation is not installed: %v", err)
	}
	held, err := linuxnft.RestoreRoutedStageProtection(ctx, executor.NFTPath, activation.Intent.Permit.Target.Scope.TenantID,
		executor.Leases, program, toBatch, activation.Intent.BatchID, current)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	change := domain.RouteStageGuardChange{SchemaVersion: domain.RouteStageGuardChangeVersion,
		Target: activation.Intent.Permit.Target, ReceiptDigest: "", Fence: 1, Action: "protect",
		ConflictDigest: strings.Repeat("1", 64),
		IssuedAt:       now.Format(time.RFC3339Nano), ExpiresAt: now.Add(30 * time.Second).Format(time.RFC3339Nano)}
	receiptDigest, err := activation.Receipt.Digest()
	if err != nil {
		t.Fatal(err)
	}
	change.ReceiptDigest = receiptDigest
	intent := linuxGuardChangeIntent{Change: change, Before: *activation.Readback,
		FromBatch: activation.Intent.BatchID, ToBatch: toBatch, Generation: current.Generation}
	raw, err := json.Marshal(intent)
	if err != nil {
		t.Fatal(err)
	}
	record := linuxGuardChangeRecord{Intent: intent, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, raw))}
	record.Result = &linuxActivationReadback{GuardDigest: held.Forwarding.Digest, ClassifierDigest: held.Prerouting.Digest,
		ObservedAt: now.Format(time.RFC3339Nano)}
	resultRaw, err := record.resultPayload()
	if err != nil {
		t.Fatal(err)
	}
	record.ResultSignature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, resultRaw))
	journal, err := openNodeJournalRaw(executor.JournalDirectory)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.close()
	if err := journal.writeRecord(linuxGuardChangeFile(activation.Intent.Permit), routeStageJournalLimit, record); err != nil {
		t.Fatal(err)
	}
}

func compileOfflineRestoreFixture(t *testing.T, ctx context.Context, scope domain.NodeRecoveryScope, classBase, guardBase, nftPath string,
) (domain.LinuxRoutedProgram, []byte, compiler.StagedRouteNodeArtifact, compiler.StagedRouteOperation, string) {
	t.Helper()
	version := strings.TrimPrefix(strings.Fields(string(mustRun(t, ctx, nftPath, "--version")))[1], "v")
	address := netip.MustParsePrefix("192.0.2.10/32")
	capabilities := compiler.LinuxDevicePolicyCapabilities{SchemaVersion: compiler.LinuxDevicePolicyCapabilitiesSchema, ReturnTable: 254,
		DirectReplies: []compiler.LinuxDevicePolicyReply{{Interface: "lan", Prefix: netip.MustParsePrefix("192.0.2.0/24")}},
		Model: compiler.LinuxDevicePolicyModel{Scope: scope, NFTVersion: version,
			Prerouting: domain.LinuxRouteChain{Table: "offline_test", Chain: "classify", LeaseID: "classified", BaseDigest: classBase},
			Forwarding: domain.LinuxRouteChain{Table: "offline_test", Chain: "guard", LeaseID: "guarded", BaseDigest: guardBase},
			Destinations: domain.LinuxBlockScope{SchemaVersion: domain.LinuxBlockScopeVersion,
				InternetDestinations:   []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
				InternalDestinations:   []netip.Prefix{netip.MustParsePrefix("203.0.113.64/26")},
				ManagementDestinations: []netip.Prefix{}},
			Sources: []domain.LinuxForwardBlock{{SubjectID: "device", Interface: "lan", Source: address}},
			Egresses: []compiler.LinuxDevicePolicyEgress{{ID: "direct", LeaseID: "direct", Interface: "wan", Family: domain.PathIPv4,
				Gateway:        netip.MustParseAddr("198.51.100.1"),
				Slot:           domain.LinuxMeshSlot{Mark: 1, Mask: 255, Table: 10001, LookupPriority: 80, TerminalPriority: 81},
				MaxPacketBytes: 1380}}}}
	type testIngress struct {
		TenantID    string   `json:"tenantId"`
		SubjectID   string   `json:"subjectId"`
		NodeID      string   `json:"nodeId"`
		NamespaceID string   `json:"namespaceId"`
		Interface   string   `json:"interface"`
		Sources     []string `json:"sources"`
	}
	type testInventory struct {
		SchemaVersion string        `json:"schemaVersion"`
		Complete      bool          `json:"complete"`
		Ingress       []testIngress `json:"ingress"`
	}
	inventory := testInventory{SchemaVersion: compiler.InventoryCompileSchema, Complete: true, Ingress: []testIngress{{
		TenantID: scope.TenantID, SubjectID: "device", NodeID: scope.NodeID, NamespaceID: scope.NamespaceID,
		Interface: "lan", Sources: []string{address.String()},
	}}}
	const block = `{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant-a","defaultAction":{"kind":"block"},"addressGroups":[],"rules":[]}`
	intent := strings.Replace(block, `"rules":[]`, `"rules":[{"id":"outbound","order":1,"match":{"sources":["192.0.2.10/32"],"destinations":["203.0.113.0/24"],"protocols":[1]},"action":{"kind":"route","egress":"direct"}}]`, 1)
	rawCapabilities, _ := json.Marshal(capabilities)
	rawInventory, _ := json.Marshal(inventory)
	raw, hash, err := compiler.CompileArtifact(scope.TenantID, compiler.LinuxDevicePolicyReleaseCompiler, []domain.Snapshot{
		snapshotForTest(domain.SnapshotIntent, intent),
		snapshotForTest(domain.SnapshotCapabilities, string(rawCapabilities)),
		snapshotForTest(domain.SnapshotInventory, string(rawInventory)),
		snapshotForTest(domain.SnapshotSources, `{"schemaVersion":"switchyard.compile-rule-sources.v1","tenantId":"tenant-a","sources":[]}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	node := compiler.StagedRouteScope{RouteScope: compiler.RouteScope{NodeID: scope.NodeID, NamespaceID: scope.NamespaceID},
		Platform: compiler.RoutePlatformLinux}
	projection, err := compiler.ProjectStagedRouteNodeArtifact(raw, scope.TenantID, node, hash)
	if err != nil {
		t.Fatal(err)
	}
	artifact, operation, err := compiler.VerifyStagedRouteNodeArtifact(projection, scope.TenantID, node, domain.ActivateIngress, hash)
	if err != nil {
		t.Fatal(err)
	}
	return artifact.Linux.EffectiveProgram(), projection, artifact, operation, hash
}

func installOfflineRestoreFixture(t *testing.T, ctx context.Context, executor RoutedExecutor, scope domain.NodeRecoveryScope,
	key ed25519.PrivateKey, program domain.LinuxRoutedProgram, projection []byte, artifact compiler.StagedRouteNodeArtifact,
	operation compiler.StagedRouteOperation, planHash string,
) linuxActivationRecord {
	t.Helper()
	holdID, batchID := randomHex(t), randomHex(t)
	if _, err := linuxnft.PrepareRoutedProtection(ctx, executor.NFTPath, scope.TenantID, executor.Leases, program); err != nil {
		t.Fatal(err)
	}
	hold, err := linuxnft.ObserveRoutedProtection(ctx, executor.NFTPath, scope.TenantID, executor.Leases, program, holdID)
	if err != nil {
		t.Fatal(err)
	}
	expiry := time.Now().Add(time.Minute)
	held, err := linuxnft.ActivateRoutedProtection(ctx, executor.NFTPath, scope.TenantID, executor.Leases, program, hold, expiry, holdID)
	if err != nil {
		t.Fatal(err)
	}
	active, err := linuxnft.ActivateRoutedStage(ctx, executor.NFTPath, scope.TenantID, executor.Leases, program, holdID, batchID, held, expiry)
	if err != nil {
		t.Fatal(err)
	}
	egress, err := executor.observeLinuxRouteEgress(ctx, artifact)
	if err != nil {
		t.Fatal(err)
	}
	back, err := executor.observeLinuxRouteReturn(ctx, artifact)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := routedDigest(executor)
	if err != nil {
		t.Fatal(err)
	}
	assignment := domain.RouteStageAssignment{Scope: scope, Platform: "linux", AuthorityID: "authority", Epoch: "epoch-1",
		AuthorityGeneration: 1, Fence: 1, Release: domain.RouteStageRelease{ResourceID: "policy",
			WorkID: "work-" + strings.Repeat("a", 64), Revision: 1, InputGeneration: 1,
			PlanHash: planHash, ArtifactDigest: strings.Repeat("b", 64)},
		ProjectedArtifactDigest: digestForTest(projection)}
	permit := domain.RouteStagePermit{SchemaVersion: domain.RouteStagePermitVersion, Assignment: assignment,
		Target: operation.Local.Identity(scope.TenantID), AttemptFence: 1, OperationID: "offline-restore-test",
		IssuedAt:  time.Now().Add(-30 * time.Second).UTC().Format(time.RFC3339Nano),
		ExpiresAt: time.Now().Add(90 * time.Second).UTC().Format(time.RFC3339Nano)}
	for _, pin := range operation.Prerequisites {
		permit.Prerequisites = append(permit.Prerequisites, domain.RouteStagePin{Identity: pin.Identity(scope.TenantID),
			AssignmentFence: 1, AttemptFence: 1, ReadyRevision: 1, ReceiptDigest: strings.Repeat("e", 64)})
	}
	intent := linuxActivationIntent{Schema: linuxActivationSchema, Permit: permit, Projection: projection, Binding: binding,
		BatchID: batchID, HoldID: holdID, HoldDigest: held.Forwarding.Digest, Before: held.Generation,
		EgressDigest: egress, ReturnDigest: back}
	encoded, err := json.Marshal(intent)
	if err != nil {
		t.Fatal(err)
	}
	record := linuxActivationRecord{Intent: intent, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, encoded)),
		Readback: &linuxActivationReadback{GuardDigest: active.Forwarding.Digest, ClassifierDigest: active.Prerouting.Digest,
			ObservedAt: time.Now().UTC().Format(time.RFC3339Nano)}}
	checkpoint, observed, err := record.digests()
	if err != nil {
		t.Fatal(err)
	}
	proof, err := domain.SignRouteStageReceipt(domain.RouteStageReceipt{SchemaVersion: domain.RouteStageReceiptVersion,
		Permit: permit, ObservedAt: record.Readback.ObservedAt, ObservationDigest: observed, JournalDigest: checkpoint}, key)
	if err != nil {
		t.Fatal(err)
	}
	record.Receipt = &proof
	return record
}

func writeOfflineRestoreJournal(t *testing.T, executor RoutedExecutor, record linuxActivationRecord) error {
	t.Helper()
	journal, err := openNodeJournalRaw(executor.JournalDirectory)
	if err != nil {
		return err
	}
	defer journal.close()
	return journal.writeRecord(linuxActivationFile(record.Intent.Permit), routeStageJournalLimit, record)
}

func snapshotForTest(kind domain.SnapshotKind, content string) domain.Snapshot {
	sum := sha256.Sum256([]byte(content))
	return domain.Snapshot{Kind: kind, Version: "v1", Digest: hex.EncodeToString(sum[:]), Content: []byte(content)}
}

func digestForTest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func randomHex(t *testing.T) string {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(raw)
}

func mustRun(t *testing.T, ctx context.Context, name string, args ...string) []byte {
	t.Helper()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %s %v", name, args, out, err)
	}
	return out
}

func stripHandles(value any) {
	switch typed := value.(type) {
	case map[string]any:
		delete(typed, "handle")
		for _, child := range typed {
			stripHandles(child)
		}
	case []any:
		for _, child := range typed {
			stripHandles(child)
		}
	}
}
