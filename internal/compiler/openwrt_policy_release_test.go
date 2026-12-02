package compiler

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func TestOpenWrtPolicyPublicationBindsNativeWitnessAndIndividualSources(t *testing.T) {
	prefix := netip.MustParsePrefix
	address := netip.MustParseAddr
	original := []byte("chain swy_roles {}\nchain swy_roles_cls {}\n")
	m := OpenWrtPolicyModel{NodeID: "node", NamespaceID: "root", OwnerTenant: "tenant", Distribution: "ImmortalWrt", SystemVersion: "24.10.4", Target: "x86/64", NFTVersion: "1.1.1",
		Lease: domain.OpenWrtForwardLease{LeaseID: "roles", NetworkInterface: "lan"}, ForwardingBaseDigest: strings.Repeat("a", 64), ClassifierBaseDigest: strings.Repeat("b", 64),
		Sources:  []domain.LinuxForwardBlock{{SubjectID: "client", Interface: "eth2", Source: prefix("10.64.10.11/32")}},
		Egresses: []OpenWrtPolicyEgress{{ID: "proxy", LeaseID: "proxy", Interface: "tun0", Gateway: address("172.19.0.2"), Mark: 0x10000, Mask: 0xff0000, Table: 10001, LookupPriority: 80, TerminalPriority: 81, MaxPacketBytes: 1380}}}
	intent := `{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"block"},"addressGroups":[],"rules":[{"id":"route","order":1,"match":{"sources":["10.64.10.11/32"],"destinations":["203.0.113.20/32"]},"action":{"kind":"route","egress":"proxy"}}]}`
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
	p := domain.OpenWrtPolicyPreparation{SchemaVersion: "switchyard.openwrt-policy-preparation.v2", OriginalDefinitions: original, PriorForwardDigest: strings.Repeat("c", 64), PriorClassifierDigest: strings.Repeat("d", 64),
		Expected:             domain.OpenWrtForwardBlockPrior{L3Device: "eth2", NetworkDigest: strings.Repeat("e", 64), FirewallDigest: strings.Repeat("f", 64), DefinitionsDigest: policyDigest(original), JumpDigest: strings.Repeat("1", 64), ActiveChainDigest: m.ForwardingBaseDigest},
		ClassifierJumpDigest: strings.Repeat("2", 64), ClassifierDigest: m.ClassifierBaseDigest, RoutingDigest: strings.Repeat("3", 64), CandidateDefinitionsDigest: policyDigest(fragment), CandidateFW4Digest: strings.Repeat("4", 64),
		Candidate: domain.OpenWrtPolicyCandidate{NamespaceDevice: 4, NamespaceInode: 4026531840, Program: program, Paths: []domain.OpenWrtPolicyRouteLease{{IngressNetwork: "lan", Path: domain.OpenWrtNativeRouteLease{
			Forward: m.Lease, EgressNetwork: "proxy", IPv4: &domain.OpenWrtPathSections{Lookup: "lookup", Terminal: "terminal", Route: "route"}, Reply: &domain.OpenWrtReplyPrefixes{IPv4: prefix("10.64.10.0/24")}, Native: domain.NativeRouteLease{
				Device: 4, Inode: 4026531840, Ingress: "eth2", Egress: "tun0", Mark: 0x10000, Mask: 0xff0000, Table: 10001, LookupPriority: 80, TerminalPriority: 81, Packets: []domain.NativeRoutePacket{{Source: address("10.64.10.11"), Destination: address("203.0.113.20"), Gateway: address("172.19.0.2")}}}}}}}}
	c := OpenWrtPolicyCapabilities{SchemaVersion: OpenWrtPolicyCapabilitiesSchema, Model: m, Preparation: p}
	capRaw, _ := json.Marshal(c)
	snapshot := func(k domain.SnapshotKind, raw []byte) domain.Snapshot {
		return domain.Snapshot{Kind: k, Version: "v1", Digest: policyDigest(raw), Content: raw}
	}
	inventory := []byte(`{"schemaVersion":"switchyard.compile-inventory.v1","complete":true,"ingress":[{"tenantId":"tenant","subjectId":"client","nodeId":"node","namespaceId":"root","interface":"eth2","sources":["10.64.10.11/32"]}]}`)
	snapshots := []domain.Snapshot{snapshot(domain.SnapshotIntent, []byte(intent)), snapshot(domain.SnapshotInventory, inventory), snapshot(domain.SnapshotCapabilities, capRaw), snapshot(domain.SnapshotSources, []byte(`{"schemaVersion":"switchyard.compile-rule-sources.v1","tenantId":"tenant","sources":[]}`))}
	raw, hash, err := CompileArtifact("tenant", OpenWrtPolicyReleaseCompiler, snapshots)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyOpenWrtPolicyRelease(raw, "tenant", hash); err != nil {
		t.Fatal(err)
	}
	traffic := PublishedTrafficQuery{NodeID: "node", NamespaceID: "root", RoleID: "client", IngressPointID: "lan",
		SubjectID: "client", Interface: "eth2", Flow: domain.Flow{Source: address("10.64.10.11"), Destination: address("203.0.113.20"), Protocol: new(uint8(6)), DestinationPort: new(uint16(443))}}
	if view, err := InspectPublishedTraffic(raw, "tenant", "policy", hash, traffic); err != nil || view.Explanation.Disposition != domain.ActionRoute || view.EgressInterface != "tun0" {
		t.Fatalf("unexpected OpenWrt explanation: %+v, %v", view, err)
	}
	scope := domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "node", NamespaceID: "root"}
	projected, err := ProjectOpenWrtPolicyArtifact(raw, scope, hash)
	if err != nil {
		t.Fatal(err)
	}
	nodeRaw, _ := json.Marshal(projected)
	if _, err := VerifyScopedOpenWrtPolicyArtifact(nodeRaw, scope, hash); err != nil {
		t.Fatal(err)
	}
	t.Run("prepared DNS release", func(t *testing.T) {
		c := c
		matcher, err := NewDNSDomainMatcher(domain.DNSDomainGroup{
			Version: domain.DNSGroupVersion{TenantID: "tenant", LibraryID: "library", GroupID: "group", Revision: 1},
			Include: []domain.DNSDomainPattern{{Kind: domain.DNSSuffix, Name: "example.test"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		group := matcher.Group()
		resolver := domain.DNSResolverScope{Node: scope, IngressPointID: "lan", ResolverID: "mosdns", Generation: 1}
		c.Model.DNS = &domain.OpenWrtDNSPolicy{Scope: resolver, IngressDevice: "eth2", ResponseSequence: "response", TimeoutSeconds: 180,
			ClientNetworks: []netip.Prefix{prefix("10.64.10.11/32")}, Group: group,
			Routes: []domain.LinuxDNSBinding{{SubjectID: "client", RuleID: "route", Group: group.Version}}}
		dnsProgram, err := CompileOpenWrtPolicyProgram("tenant", analysis.Resolved.Policy, c.Model)
		if err != nil {
			t.Fatal(err)
		}
		dnsFragment, err := RenderOpenWrtPolicy(dnsProgram)
		if err != nil {
			t.Fatal(err)
		}
		c.Preparation.Candidate.Program = dnsProgram
		c.Preparation.CandidateDefinitionsDigest = policyDigest(dnsFragment)
		c.Preparation.DNS = &domain.OpenWrtDNSPreparation{ConfigFilename: "config.yaml", ConfigDigest: strings.Repeat("6", 64), OriginalDigest: strings.Repeat("7", 64), CandidateDigest: strings.Repeat("8", 64)}
		capabilities, _ := json.Marshal(c)
		ref, _ := json.Marshal(group.Version)
		dnsIntent := strings.Replace(intent, `"destinations":`, `"destinationDomainGroups":[`+string(ref)+`],"destinations":`, 1)
		dnsSnapshots := append([]domain.Snapshot(nil), snapshots...)
		dnsSnapshots[0] = snapshot(domain.SnapshotIntent, []byte(dnsIntent))
		dnsSnapshots[2] = snapshot(domain.SnapshotCapabilities, capabilities)
		raw, planHash, err := CompileArtifact("tenant", OpenWrtPolicyReleaseCompiler, dnsSnapshots)
		if err != nil || planHash == hash {
			t.Fatalf("compile exact DNS intent: %v", err)
		}
		if view, err := InspectPublishedTraffic(raw, "tenant", "policy", planHash, traffic); err != nil || view.Unavailable != "dns-membership-unobserved" {
			t.Fatalf("DNS diagnosis claimed unobserved membership: %+v, %v", view, err)
		}
		artifact, err := ProjectOpenWrtPolicyArtifact(raw, scope, planHash)
		if err != nil {
			t.Fatal(err)
		}
		scoped, _ := json.Marshal(artifact)
		if _, err := VerifyScopedOpenWrtPolicyArtifact(scoped, scope, planHash); err != nil {
			t.Fatal(err)
		}
		otherRef := strings.Replace(string(ref), `"revision":"1"`, `"revision":"2"`, 1)
		dnsSnapshots[0] = snapshot(domain.SnapshotIntent, []byte(strings.Replace(dnsIntent, string(ref), otherRef, 1)))
		if _, _, err := CompileArtifact("tenant", OpenWrtPolicyReleaseCompiler, dnsSnapshots); !IsDNSPolicyCapabilityRejection(err) {
			t.Fatalf("mismatched DNS group version: %v", err)
		}
		dnsSnapshots[2] = snapshots[2]
		dnsSnapshots[0] = snapshot(domain.SnapshotIntent, []byte(dnsIntent))
		if _, _, err := CompileArtifact("tenant", OpenWrtPolicyReleaseCompiler, dnsSnapshots); !IsDNSPolicyCapabilityRejection(err) {
			t.Fatalf("DNS accepted without a native profile: %v", err)
		}

		neutral := c
		neutral.Model.DNS = nil
		neutral.Model.Sources = append(neutral.Model.Sources, domain.LinuxForwardBlock{SubjectID: "client", Interface: "eth2", Source: prefix("2001:db8:1::11/128")})
		neutral.Model.Egresses = append(neutral.Model.Egresses, OpenWrtPolicyEgress{ID: "proxy", LeaseID: "proxy6", Interface: "tun0",
			Gateway: address("2001:db8:2::1"), Mark: 0x20000, Mask: 0xff0000, Table: 10002, LookupPriority: 82, TerminalPriority: 83, MaxPacketBytes: 1380})
		neutral.DNSResolver = &domain.OpenWrtDNSResolverProfile{Scope: resolver, IngressDevice: "eth2", ResponseSequence: "response", TimeoutSeconds: 180}
		neutralBytes, _ := json.Marshal(neutral)
		dualIntent := strings.Replace(dnsIntent, `"203.0.113.20/32"`, `"203.0.113.20/32","2001:db8:3::20/128"`, 1)
		candidate := []byte(strings.Replace(dualIntent, `"10.64.10.11/32"`, `"10.64.10.11/32","2001:db8:1::11/128"`, 1))
		inputs := domain.CompilationInputs{TenantID: "tenant", Capabilities: snapshot(domain.SnapshotCapabilities, neutralBytes), Sources: snapshots[3]}
		if got, err := OpenWrtDNSPreparationReferences(inputs, candidate); err != nil || len(got) != 1 || got[0] != group.Version {
			t.Fatalf("failed to select the exact browser DNS group: %v", err)
		}
		job := domain.PolicyPreparationJob{Scope: scope, Baseline: inputs, Candidate: candidate, OpenWrtDNSGroup: &group}
		resolved, err := ResolvePreparationIntent(job)
		if err != nil {
			t.Fatal(err)
		}
		model, err := OpenWrtDNSPreparationModel(job, neutral)
		if err != nil {
			t.Fatal(err)
		}
		dual, err := CompileOpenWrtPolicyProgram("tenant", resolved.Policy, model)
		if err != nil || len(dual.Routing.Routes) != 2 ||
			dual.Routing.Routes[0].Gateway.BitLen() == dual.Routing.Routes[1].Gateway.BitLen() {
			t.Fatalf("DNS rule did not use both verified address-family leases for the same logical egress: %v", err)
		}
	})
	// A native declaration change must change the identity even when policy
	// semantics are identical. Neither a source swap nor unknown fields survive.
	c.Preparation.RoutingDigest = strings.Repeat("5", 64)
	changed, _ := json.Marshal(c)
	snapshots[2] = snapshot(domain.SnapshotCapabilities, changed)
	_, next, err := CompileArtifact("tenant", OpenWrtPolicyReleaseCompiler, snapshots)
	if err != nil || next == hash {
		t.Fatal("native proof did not bind the plan", err)
	}
	snapshots[1] = snapshot(domain.SnapshotInventory, []byte(strings.Replace(string(inventory), "10.64.10.11/32", "10.64.10.12/32", 1)))
	if _, _, err := CompileArtifact("tenant", OpenWrtPolicyReleaseCompiler, snapshots); err == nil {
		t.Fatal("unobserved source compiled")
	}
	snapshots[1] = snapshot(domain.SnapshotInventory, inventory)
	snapshots[2] = snapshot(domain.SnapshotCapabilities, []byte(strings.Replace(string(capRaw), `"schemaVersion":`, `"unknown":true,"schemaVersion":`, 1)))
	if _, _, err := CompileArtifact("tenant", OpenWrtPolicyReleaseCompiler, snapshots); err == nil {
		t.Fatal("unknown native capability field accepted")
	}
}
