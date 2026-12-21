package compiler

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func TestEgressCatalogValidatesMixedOwnershipAndRetainsScopes(t *testing.T) {
	snapshots := mixedRouteFixtures(t, false, false)
	rows, err := InventoryEgressCatalog("tenant", MixedRouteReleaseCompiler, snapshots)
	if err != nil || len(rows) < 2 {
		t.Fatalf("mixed catalogue: %+v %v", rows, err)
	}
	linux, pf := false, false
	for _, row := range rows {
		if row.EgressID == "" || row.NativeInterface == "" || row.NodeID == "" || row.NamespaceID == "" || row.LeaseID == "" || (row.Availability != "unknown" && row.Availability != "available" && row.Availability != "unavailable") {
			t.Fatalf("lost provenance: %+v", row)
		}
		if row.Platform == "linux" {
			linux = true
		}
		if row.Platform == "opnsense" {
			pf = true
			if row.SubjectID == "" || row.NativeConfigurationID == "" || row.Gateway == "" {
				t.Fatalf("lost PF binding: %+v", row)
			}
		}
	}
	if !linux || !pf {
		t.Fatal("missing a backend")
	}
	slices.Reverse(snapshots)
	again, err := InventoryEgressCatalog("tenant", MixedRouteReleaseCompiler, snapshots)
	if err != nil || !slices.Equal(rows, again) {
		t.Fatalf("unstable order: %+v %v", again, err)
	}
	if result, err := InventoryEgressCatalog("tenant", MixedRouteReleaseCompiler, mixedRouteFixtures(t, false, true)); err == nil || result != nil {
		t.Fatal("accepted conflicting node ownership")
	}
	if _, err := InventoryEgressCatalog("foreign", MixedRouteReleaseCompiler, snapshots); err == nil {
		t.Fatal("accepted other tenant")
	}
	if _, err := InventoryEgressCatalog("tenant", "unknown-backend", snapshots); err == nil {
		t.Fatal("accepted unknown compiler")
	}
}

func TestOpenWrtDeviceOnlyEgressCatalogOmitsInvalidGateway(t *testing.T) {
	prefix := netip.MustParsePrefix
	address := netip.MustParseAddr
	original := []byte("chain swy_roles {}\nchain swy_roles_cls {}\n")
	m := OpenWrtPolicyModel{
		NodeID: "node", NamespaceID: "root", OwnerTenant: "tenant",
		Distribution: "ImmortalWrt", SystemVersion: "24.10.4", Target: "x86/64", NFTVersion: "1.1.1",
		Lease:                domain.OpenWrtForwardLease{LeaseID: "roles", NetworkInterface: "lan"},
		ForwardingBaseDigest: strings.Repeat("a", 64), ClassifierBaseDigest: strings.Repeat("b", 64),
		Sources: []domain.LinuxForwardBlock{
			{SubjectID: "c4", Interface: "br-lan", Source: prefix("192.0.2.2/32")},
			{SubjectID: "c6", Interface: "br-lan", Source: prefix("2001:db8:1::2/128")},
		},
		Egresses: []OpenWrtPolicyEgress{
			{ID: "tun2", LeaseID: "policy_tun2", Interface: "tun2", Family: domain.PathIPv4, Mark: 1 << 24, Mask: 0xff000000, Table: 10002, LookupPriority: 72, TerminalPriority: 73, MaxPacketBytes: 1380},
			{ID: "tun2", LeaseID: "policy_tun2_6", Interface: "tun2", Family: domain.PathIPv6, Mark: 2 << 24, Mask: 0xff000000, Table: 10003, LookupPriority: 74, TerminalPriority: 75, MaxPacketBytes: 1380},
		},
	}
	intent := `{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"block"},"addressGroups":[],"rules":[{"id":"route","order":1,"match":{"destinations":["203.0.113.20/32","2001:db8:9::1/128"]},"action":{"kind":"route","egress":"tun2"}}]}`
	analysis, err := AnalyzeIntentSnapshot("tenant", domain.Snapshot{Kind: domain.SnapshotIntent, Version: "v1", Digest: policyDigest([]byte(intent)), Content: []byte(intent)})
	if err != nil {
		t.Fatal(err)
	}
	program, err := CompileOpenWrtPolicyProgram("tenant", analysis.Resolved.Policy, m)
	if err != nil {
		t.Fatal(err)
	}
	fragment, err := RenderOpenWrtPolicy(program)
	if err != nil {
		t.Fatal(err)
	}
	paths := []domain.OpenWrtPolicyRouteLease{
		{IngressNetwork: "lan", Path: domain.OpenWrtNativeRouteLease{
			Forward: m.Lease, EgressNetwork: "tun2", IPv4: &domain.OpenWrtPathSections{Lookup: "l4", Terminal: "t4", Route: "r4"}, Reply: &domain.OpenWrtReplyPrefixes{IPv4: prefix("192.0.2.0/24")},
			Native: domain.NativeRouteLease{Device: 4, Inode: 4026531840, Ingress: "br-lan", Egress: "tun2", Mark: 1 << 24, Mask: 0xff000000, Table: 10002, LookupPriority: 72, TerminalPriority: 73,
				Packets: []domain.NativeRoutePacket{{Source: address("192.0.2.2"), Destination: address("203.0.113.20"), DeviceRoute: true}}}}},
		{IngressNetwork: "lan", Path: domain.OpenWrtNativeRouteLease{
			Forward: m.Lease, EgressNetwork: "tun2", IPv6: &domain.OpenWrtPathSections{Lookup: "l6", Terminal: "t6", Route: "r6"}, Reply: &domain.OpenWrtReplyPrefixes{IPv6: prefix("2001:db8:1::/64")},
			Native: domain.NativeRouteLease{Device: 4, Inode: 4026531840, Ingress: "br-lan", Egress: "tun2", Mark: 2 << 24, Mask: 0xff000000, Table: 10003, LookupPriority: 74, TerminalPriority: 75,
				Packets: []domain.NativeRoutePacket{{Source: address("2001:db8:1::2"), Destination: address("2001:db8:9::1"), DeviceRoute: true}}}}},
	}
	p := domain.OpenWrtPolicyPreparation{
		SchemaVersion: "switchyard.openwrt-policy-preparation.v2", OriginalDefinitions: original,
		PriorForwardDigest: strings.Repeat("c", 64), PriorClassifierDigest: strings.Repeat("d", 64),
		Expected:             domain.OpenWrtForwardBlockPrior{L3Device: "br-lan", NetworkDigest: strings.Repeat("e", 64), FirewallDigest: strings.Repeat("f", 64), DefinitionsDigest: policyDigest(original), JumpDigest: strings.Repeat("1", 64), ActiveChainDigest: m.ForwardingBaseDigest},
		ClassifierJumpDigest: strings.Repeat("2", 64), ClassifierDigest: m.ClassifierBaseDigest, RoutingDigest: strings.Repeat("3", 64), CandidateDefinitionsDigest: policyDigest(fragment), CandidateFW4Digest: strings.Repeat("4", 64),
		Candidate: domain.OpenWrtPolicyCandidate{NamespaceDevice: 4, NamespaceInode: 4026531840, Program: program, Paths: paths},
	}
	capRaw, _ := json.Marshal(OpenWrtPolicyCapabilities{SchemaVersion: OpenWrtPolicyCapabilitiesSchema, Model: m, Preparation: p})
	snapshot := func(k domain.SnapshotKind, raw []byte) domain.Snapshot {
		return domain.Snapshot{Kind: k, Version: "v1", Digest: policyDigest(raw), Content: raw}
	}
	inventory := []byte(`{"schemaVersion":"switchyard.compile-inventory.v1","complete":true,"ingress":[{"tenantId":"tenant","subjectId":"c4","nodeId":"node","namespaceId":"root","interface":"br-lan","sources":["192.0.2.2/32"]},{"tenantId":"tenant","subjectId":"c6","nodeId":"node","namespaceId":"root","interface":"br-lan","sources":["2001:db8:1::2/128"]}]}`)
	snapshots := []domain.Snapshot{
		snapshot(domain.SnapshotIntent, []byte(intent)),
		snapshot(domain.SnapshotInventory, inventory),
		snapshot(domain.SnapshotCapabilities, capRaw),
		snapshot(domain.SnapshotSources, []byte(`{"schemaVersion":"switchyard.compile-rule-sources.v1","tenantId":"tenant","sources":[]}`)),
	}
	rows, err := InventoryEgressCatalog("tenant", OpenWrtPolicyReleaseCompiler, snapshots)
	if err != nil || len(rows) != 2 {
		t.Fatalf("openwrt egress catalog: %+v %v", rows, err)
	}
	seenFamilies := map[string]bool{}
	for _, row := range rows {
		if row.Platform != "openwrt" || row.Gateway != "" || !row.PolicySelectable {
			t.Fatalf("unexpected openwrt device-only egress row: %+v", row)
		}
		seenFamilies[row.Family] = true
	}
	if !seenFamilies["ipv4"] || !seenFamilies["ipv6"] {
		t.Fatalf("expected both ipv4 and ipv6 families, got: %+v", seenFamilies)
	}
}
