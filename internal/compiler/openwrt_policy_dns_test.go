package compiler

import (
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func TestOpenWrtOrderedDNSRulesUseDifferentVerifiedEgresses(t *testing.T) {
	scope := domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "router", NamespaceID: "root"}
	makeGroup := func(id string) domain.DNSDomainGroup {
		t.Helper()
		group, err := NewDNSDomainMatcher(domain.DNSDomainGroup{
			Version: domain.DNSGroupVersion{TenantID: scope.TenantID, LibraryID: "lib", GroupID: id, Revision: 1},
			Include: []domain.DNSDomainPattern{{Kind: domain.DNSSuffix, Name: id + ".test"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return group.Group()
	}
	first, second := makeGroup("first"), makeGroup("second")
	resolver := domain.DNSResolverScope{Node: scope, IngressPointID: "lan", ResolverID: "mosdns", Generation: 1}
	model := OpenWrtPolicyModel{
		NodeID: scope.NodeID, NamespaceID: scope.NamespaceID, OwnerTenant: scope.TenantID,
		Distribution: "OpenWrt", SystemVersion: "25.12.6", Target: "x86/64", NFTVersion: "1.1.6",
		Lease:                domain.OpenWrtForwardLease{LeaseID: "roles", NetworkInterface: "lan"},
		ForwardingBaseDigest: strings.Repeat("a", 64), ClassifierBaseDigest: strings.Repeat("b", 64),
		Sources: []domain.LinuxForwardBlock{
			{SubjectID: "client", Interface: "eth0", Source: netip.MustParsePrefix("10.0.0.42/32")},
			{SubjectID: "client", Interface: "eth0", Source: netip.MustParsePrefix("2001:db8:1::42/128")},
		},
	}
	for i, exit := range []struct{ id, iface, gateway string }{
		{"wan-a", "eth1", "192.0.2.1"}, {"wan-a", "eth1", "2001:db8:2::1"},
		{"wan-b", "eth2", "198.51.100.1"}, {"wan-b", "eth2", "2001:db8:3::1"},
	} {
		slot := uint32(i)
		model.Egresses = append(model.Egresses, OpenWrtPolicyEgress{ID: exit.id, LeaseID: exit.id + "-" + exit.gateway[:2], Interface: exit.iface,
			Gateway: netip.MustParseAddr(exit.gateway), Mark: (slot + 1) << 24, Mask: 0xff000000,
			Table: 100 + slot, LookupPriority: 100 + 2*slot, TerminalPriority: 101 + 2*slot, MaxPacketBytes: 1300 + 50*slot})
	}
	makeIntent := func(firstOrder, secondOrder int64) []byte {
		t.Helper()
		const destinations = `"destinations":["203.0.113.20/32","2001:db8:99::20/128"]`
		firstRef, _ := json.Marshal(first.Version)
		secondRef, _ := json.Marshal(second.Version)
		rule := func(id string, order int64, group []byte, egress string) map[string]any {
			return map[string]any{"id": id, "order": order, "match": json.RawMessage(`{` + destinations + `,"destinationDomainGroups":[` + string(group) + `]}`),
				"action": map[string]string{"kind": "route", "egress": egress}}
		}
		// Physical JSON order differs from the intentional first match order.
		raw, _ := json.Marshal(map[string]any{"schemaVersion": "switchyard.intent.v1", "tenantId": scope.TenantID,
			"defaultAction": map[string]string{"kind": "block"}, "addressGroups": []any{},
			"rules": []any{rule("second", secondOrder, secondRef, "wan-b"), rule("first", firstOrder, firstRef, "wan-a")}})
		return raw
	}
	snapshot := func(kind domain.SnapshotKind, raw []byte) domain.Snapshot {
		return domain.Snapshot{Kind: kind, Version: "v1", Digest: policyDigest(raw), Content: raw}
	}
	baseline := OpenWrtPolicyCapabilities{SchemaVersion: OpenWrtPolicyCapabilitiesSchema, Model: model,
		DNSResolver: &domain.OpenWrtDNSResolverProfile{Scope: resolver, IngressDevice: "eth0", ResponseSequence: "response", TimeoutSeconds: 120}}
	capabilities, _ := json.Marshal(baseline)
	inputs := domain.CompilationInputs{TenantID: scope.TenantID, Capabilities: snapshot(domain.SnapshotCapabilities, capabilities),
		Sources: snapshot(domain.SnapshotSources, []byte(`{"schemaVersion":"switchyard.compile-rule-sources.v1","tenantId":"tenant","sources":[]}`))}
	candidate := makeIntent(10, 20)
	refs, err := OpenWrtDNSPreparationReferences(inputs, candidate)
	if err != nil || !slices.Equal(refs, []domain.DNSGroupVersion{first.Version, second.Version}) {
		t.Fatalf("exact ordered group versions: %v, %v", refs, err)
	}
	job := domain.PolicyPreparationJob{Scope: scope, Baseline: inputs, Candidate: candidate,
		OpenWrtDNSGroup: &first, OpenWrtDNSAdditionalGroups: []domain.DNSDomainGroup{second}}
	prepared, err := OpenWrtDNSPreparationModel(job, baseline)
	if err != nil {
		t.Fatal(err)
	}
	intent, err := ResolvePreparationIntent(job)
	if err != nil {
		t.Fatal(err)
	}
	program, err := CompileOpenWrtPolicyProgram(scope.TenantID, intent.Policy, prepared)
	if err != nil {
		t.Fatal(err)
	}
	effective, err := OpenWrtEffectiveRouting(program)
	if err != nil || len(effective.Routes) != 4 {
		t.Fatalf("want both rules for both families: %+v, %v", effective.Routes, err)
	}
	for i, route := range effective.Routes {
		group, exit := first.Version, "wan-a"
		if i >= 2 {
			group, exit = second.Version, "wan-b"
		}
		family := domain.PathIPv4
		if route.Destination.Is6() {
			family = domain.PathIPv6
		}
		set, _ := OpenWrtDNSSetIdentity(domain.DNSAddressSetKey{Resolver: resolver, Group: group, Family: family})
		if route.DNSSet != set || route.EgressID != exit || route.RuleID != group.GroupID {
			t.Fatalf("incorrect rule order or selector: %+v", route)
		}
	}
	guard, classifier, err := OpenWrtPolicyTransactions(program)
	if err != nil || strings.Contains(string(classifier), `"key":"length"`) || !strings.Contains(string(guard), `"key":"length"`) {
		t.Fatalf("MTU must protect the chosen exit without enabling an implicit fallback: %v", err)
	}
	fragment, err := RenderOpenWrtPolicy(program)
	if err != nil || strings.Count(string(fragment), "\nset ")+1 != 4 {
		t.Fatalf("want four versioned sets: %v", err)
	}
	frozen, _ := json.Marshal(OpenWrtPolicyCapabilities{SchemaVersion: OpenWrtPolicyCapabilitiesSchema, Model: prepared, DNSResolver: baseline.DNSResolver})
	reordered := snapshot(domain.SnapshotIntent, makeIntent(20, 10))
	analysis, err := AnalyzePolicyDraftSnapshot(scope.TenantID, reordered)
	if err != nil {
		t.Fatal(err)
	}
	err = validateDNSForRelease(analysis, OpenWrtPolicyReleaseCompiler, snapshot(domain.SnapshotCapabilities, frozen))
	var diagnostic CompileDiagnostic
	if !errors.As(err, &diagnostic) || diagnostic.Code != "native-preparation-required" {
		t.Fatalf("reordering must invalidate the old native preparation: %v", err)
	}
	diff, err := DiffInstalledDNSIntent(scope.TenantID, snapshot(domain.SnapshotIntent, candidate), reordered)
	if err != nil || !diff.DNSDependent || !slices.Equal(diff.CandidateOrder, []string{"second", "first"}) {
		t.Fatalf("version comparison lost DNS rule order: %+v, %v", diff, err)
	}
}
