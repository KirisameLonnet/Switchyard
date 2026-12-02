package compiler

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func TestMixedV2PinsLinuxDNSMembershipToProvenRoute(t *testing.T) {
	digest := func(data []byte) string {
		sum := sha256.Sum256(data)
		return hex.EncodeToString(sum[:])
	}
	snapshots := mixedRouteFixtures(t, true, false)
	inventory := &snapshots[1]
	inventory.Content = bytes.Replace(inventory.Content, []byte(MixedRouteInventorySchema), []byte(MixedRouteInventorySchemaV2), 1)
	inventory.Digest = digest(inventory.Content)
	var caps mixedCapabilityObservation
	if err := json.Unmarshal(snapshots[2].Content, &caps); err != nil {
		t.Fatal(err)
	}
	caps.SchemaVersion = MixedRouteCapabilitiesSchemaV2
	forward, err := NewDNSDomainMatcher(domain.DNSDomainGroup{
		Version: domain.DNSGroupVersion{TenantID: "tenant", LibraryID: "library", GroupID: "web", Revision: 1},
		Include: []domain.DNSDomainPattern{{Kind: domain.DNSSuffix, Name: "example.test"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	group := forward.Group()
	local := StagedRouteScope{RouteScope: RouteScope{NodeID: "n1", NamespaceID: "ns"}, Platform: RoutePlatformLinux}
	caps.LinuxDNS = []domain.LinuxStagedDNSPlan{{
		Scope: domain.DNSResolverScope{Node: domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "n1", NamespaceID: "ns"},
			IngressPointID: "lan", ResolverID: "lan-dns", Generation: 1},
		IngressDevice: "ingress", TimeoutSeconds: 90, Groups: []domain.DNSDomainGroup{group},
		Routes: []domain.LinuxDNSBinding{{SubjectID: "role", RuleID: "tunnel", Group: group.Version}},
	}}
	writeCaps := func() {
		t.Helper()
		body, err := json.Marshal(caps)
		if err != nil {
			t.Fatal(err)
		}
		snapshots[2].Content, snapshots[2].Digest = body, digest(body)
	}
	writeCaps()
	artifact, hash, err := CompileArtifact("tenant", MixedRouteReleaseCompilerV2, snapshots)
	if err != nil {
		t.Fatal(err)
	}
	projection, err := ProjectStagedRouteNodeArtifact(artifact, "tenant", local, hash)
	if err != nil {
		t.Fatal(err)
	}
	stage, _, err := VerifyStagedRouteNodeArtifact(projection, "tenant", local, domain.ActivateIngress, hash)
	if err != nil || stage.Linux.DNS == nil {
		t.Fatalf("scope failed to verify the DNS release: %v", err)
	}
	program := stage.Linux.EffectiveProgram()
	expected, _ := LinuxDNSSetIdentity(domain.DNSAddressSetKey{Resolver: caps.LinuxDNS[0].Scope, Group: group.Version, Family: domain.PathIPv4}, program.Prerouting.Table)
	if len(program.Routes) != 1 || program.Routes[0].DNSSet != expected || program.Routes[0].Destination.String() != "203.0.113.80" {
		t.Fatal("the native set did not intersect the proven route")
	}
	fwd, pre, err := RenderLinuxHostRouteNFT(program)
	if err != nil || !bytes.Contains(fwd, []byte("@"+expected)) || !bytes.Contains(pre, []byte("@"+expected)) {
		t.Fatalf("the forwarding guard and classification did not use the same membership: %v", err)
	}
	protocol, port := uint8(17), uint16(4443)
	packet := CompiledPacket{NodeID: "n1", NamespaceID: "ns", Interface: "ingress", SubjectID: "role",
		Flow: domain.Flow{Source: netip.MustParseAddr("192.0.2.42"), Destination: netip.MustParseAddr("203.0.113.80"), Protocol: &protocol, DestinationPort: &port}}
	explanation, err := ExplainCompiledTraffic(artifact, "tenant", hash, packet)
	if err != nil || explanation.Disposition != "" || explanation.Reason != "dns-membership-unobserved" {
		t.Fatalf("the frozen plan guessed live DNS membership: %v %v", explanation, err)
	}
	tampered := bytes.Replace(projection, []byte(`"resolverId":"lan-dns"`), []byte(`"resolverId":"other-dns"`), 1)
	if _, _, err := VerifyStagedRouteNodeArtifact(tampered, "tenant", local, domain.ActivateIngress, hash); err == nil {
		t.Fatal("the node accepted a DNS profile outside the signed stage digest")
	}
	caps.LinuxDNS[0].Routes[0].Group.Digest = strings.Repeat("0", 64)
	writeCaps()
	if _, _, err := CompileArtifact("tenant", MixedRouteReleaseCompilerV2, snapshots); err == nil {
		t.Fatal("the compiler accepted a group version outside the frozen release")
	}
}
