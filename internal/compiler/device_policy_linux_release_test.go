package compiler

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func TestLinuxDevicePolicyReleaseBindsNativeScopeAndWithdrawal(t *testing.T) {
	scope := domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "router", NamespaceID: "root"}
	address := netip.MustParsePrefix("192.0.2.10/32")
	c := LinuxDevicePolicyCapabilities{SchemaVersion: LinuxDevicePolicyCapabilitiesSchema, ReturnTable: 254,
		DirectReplies: []LinuxDevicePolicyReply{{"lan", netip.MustParsePrefix("192.0.2.0/24")}},
		Model: LinuxDevicePolicyModel{Scope: scope, NFTVersion: "1.1.7",
			Prerouting: domain.LinuxRouteChain{Table: "owned", Chain: "classify", LeaseID: "classify", BaseDigest: strings.Repeat("a", 64)},
			Forwarding: domain.LinuxRouteChain{Table: "owned", Chain: "guard", LeaseID: "guard", BaseDigest: strings.Repeat("b", 64)},
			Destinations: domain.LinuxBlockScope{SchemaVersion: domain.LinuxBlockScopeVersion,
				InternetDestinations:   []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
				InternalDestinations:   []netip.Prefix{netip.MustParsePrefix("203.0.113.64/26")},
				ManagementDestinations: []netip.Prefix{}},
			Sources: []domain.LinuxForwardBlock{{SubjectID: "observer", Interface: "lan", Source: address}},
			Egresses: []LinuxDevicePolicyEgress{{ID: "direct", LeaseID: "direct", Interface: "wan", Family: domain.PathIPv4, Gateway: netip.MustParseAddr("198.51.100.1"),
				Slot: domain.LinuxMeshSlot{Mark: 1, Mask: 255, Table: 10001, LookupPriority: 80, TerminalPriority: 81}, MaxPacketBytes: 1380}}}}
	inventory := compileInventory{SchemaVersion: InventoryCompileSchema, Complete: true, Ingress: []compileIngress{
		{TenantID: scope.TenantID, NodeID: scope.NodeID, NamespaceID: scope.NamespaceID, Interface: "lan", SubjectID: "device", Sources: []netip.Prefix{address}},
	}}
	const block = `{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"block"},"addressGroups":[],"rules":[]}`
	intent := strings.Replace(block, `"rules":[]`, `"rules":[{"id":"outbound","order":1,"match":{"sources":["192.0.2.10/32"],"destinations":["203.0.113.0/24"],"protocols":[1]},"action":{"kind":"route","egress":"direct"}}]`, 1)
	compile := func(intent string, c LinuxDevicePolicyCapabilities, inventory compileInventory) ([]byte, string, error) {
		capability, _ := json.Marshal(c)
		ingress, _ := json.Marshal(inventory)
		return CompileArtifact(scope.TenantID, LinuxDevicePolicyReleaseCompiler, []domain.Snapshot{
			snapshot(domain.SnapshotIntent, "v1", intent),
			snapshot(domain.SnapshotCapabilities, "v1", string(capability)),
			snapshot(domain.SnapshotInventory, "v1", string(ingress)),
			snapshot(domain.SnapshotSources, "v1", `{"schemaVersion":"switchyard.compile-rule-sources.v1","tenantId":"tenant","sources":[]}`),
		})
	}
	raw, hash, err := compile(intent, c, inventory)
	if err != nil {
		t.Fatal(err)
	}
	node := stageProjectionScopeForTest(scope)
	projection, err := ProjectStagedRouteNodeArtifact(raw, scope.TenantID, node, hash)
	if err != nil {
		t.Fatal(err)
	}
	artifact, activation, err := VerifyStagedRouteNodeArtifact(projection, scope.TenantID, node, domain.ActivateIngress, hash)
	if err != nil || len(artifact.Scopes) != 1 || len(activation.Prerequisites) != 3 || artifact.Linux.Return == nil {
		t.Fatalf("expected one node with independently bound return and protection stages: %v", err)
	}
	for _, route := range artifact.Linux.Program.Routes {
		if route.IPProtocol == nil || *route.IPProtocol != 1 {
			t.Fatal("protocol-only rule included a different protocol")
		}
	}
	packet := CompiledPacket{NodeID: scope.NodeID, NamespaceID: scope.NamespaceID, SubjectID: "device", Interface: "lan",
		Flow: domain.Flow{Source: address.Addr(), Destination: netip.MustParseAddr("203.0.113.9"), Protocol: new(uint8(1))}}
	explanation, err := ExplainCompiledTraffic(raw, scope.TenantID, hash, packet)
	if err != nil || explanation.Disposition != domain.ActionRoute || explanation.Route == nil {
		t.Fatalf("cannot explain the native route: %v", err)
	}
	packet.Flow.Destination = netip.MustParseAddr("203.0.113.70")
	if _, err := ExplainCompiledTraffic(raw, scope.TenantID, hash, packet); !errors.Is(err, ErrUnprovenIngress) {
		t.Fatalf("explanation claimed ownership of an internal destination: %v", err)
	}
	inventory.Ingress = []compileIngress{}
	if _, _, err := compile(block, c, inventory); err == nil {
		t.Fatal("ordinary empty input compiled as a withdrawal")
	}
	c.WithdrawalOf = LinuxRoutedProgramDigest(artifact.Linux.Program)
	cleared, clearedHash, err := compile(block, c, inventory)
	if err != nil || hash == clearedHash {
		t.Fatalf("compile exact predecessor withdrawal: %v", err)
	}
	projected, err := ProjectStagedRouteNodeArtifact(cleared, scope.TenantID, node, clearedHash)
	if err != nil {
		t.Fatal(err)
	}
	withdrawn, _, err := VerifyStagedRouteNodeArtifact(projected, scope.TenantID, node, domain.ActivateIngress, clearedHash)
	if err != nil || withdrawn.Linux.Program.DevicePolicy.WithdrawalOf != c.WithdrawalOf ||
		len(withdrawn.Linux.Program.ManagedSources) != 0 || withdrawn.Linux.Return != nil {
		t.Fatalf("withdrawal proof permitted a new classifier: %v", err)
	}
}

func stageProjectionScopeForTest(scope domain.NodeRecoveryScope) StagedRouteScope {
	return StagedRouteScope{RouteScope: RouteScope{NodeID: scope.NodeID, NamespaceID: scope.NamespaceID}, Platform: RoutePlatformLinux}
}
