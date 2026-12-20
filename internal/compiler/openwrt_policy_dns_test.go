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
	if err != nil || strings.Contains(string(classifier), `"key":"length"`) || strings.Contains(string(guard), `"key":"length"`) {
		t.Fatalf("classification and guard must not filter on packet length (avoiding oversize bypass/leak): %v", err)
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

// selectorDNSIntent rewrites the ordered DNS rules of the fixture so the first
// rule carries an ordered candidate list. The DNS predicate still comes from
// the frozen group, so the class must keep its set and gain a selector group.
func selectorDNSFixture(t *testing.T) (domain.OpenWrtPolicyProgram, domain.OpenWrtDNSPolicy, domain.DNSGroupVersion) {
	t.Helper()
	scope := domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "router", NamespaceID: "root"}
	group, err := NewDNSDomainMatcher(domain.DNSDomainGroup{
		Version: domain.DNSGroupVersion{TenantID: scope.TenantID, LibraryID: "lib", GroupID: "domestic", Revision: 1},
		Include: []domain.DNSDomainPattern{{Kind: domain.DNSSuffix, Name: "domestic.test"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	frozen := group.Group()
	resolver := domain.DNSResolverScope{Node: scope, IngressPointID: "lan", ResolverID: "mosdns", Generation: 1}
	model := OpenWrtPolicyModel{
		NodeID: scope.NodeID, NamespaceID: scope.NamespaceID, OwnerTenant: scope.TenantID,
		Distribution: "OpenWrt", SystemVersion: "25.12.6", Target: "x86/64", NFTVersion: "1.1.6",
		Lease:                domain.OpenWrtForwardLease{LeaseID: "roles", NetworkInterface: "lan"},
		ForwardingBaseDigest: strings.Repeat("a", 64), ClassifierBaseDigest: strings.Repeat("b", 64),
		Sources: []domain.LinuxForwardBlock{{SubjectID: "client", Interface: "eth0", Source: netip.MustParsePrefix("10.0.0.42/32")}},
		Egresses: []OpenWrtPolicyEgress{
			{ID: "wan-a", LeaseID: "lease-a", Interface: "eth1", Gateway: netip.MustParseAddr("192.0.2.1"), Mark: 0x01000000, Mask: 0xff000000,
				Table: 100, LookupPriority: 100, TerminalPriority: 101, MaxPacketBytes: 1300},
			{ID: "wan-b", LeaseID: "lease-b", Interface: "eth2", Gateway: netip.MustParseAddr("198.51.100.1"), Mark: 0x02000000, Mask: 0xff000000,
				Table: 200, LookupPriority: 200, TerminalPriority: 201, MaxPacketBytes: 1300},
		},
	}
	reference, _ := json.Marshal(frozen.Version)
	policy := domain.Policy{Default: &domain.Action{Kind: domain.ActionBlock}, Rules: []domain.Rule{{
		ID: "domestic", Order: 10,
		Match:  domain.Match{Destinations: []netip.Prefix{netip.MustParsePrefix("203.0.113.20/32")}},
		Action: domain.Action{Kind: domain.ActionRoute, Egress: "wan-a", Alternatives: []string{"wan-b"}},
	}}}
	model.DNS = &domain.OpenWrtDNSPolicy{Scope: resolver, IngressDevice: "eth0", ResponseSequence: "response", TimeoutSeconds: 120,
		ClientNetworks: []netip.Prefix{netip.MustParsePrefix("10.0.0.42/32")}, Group: frozen,
		Routes: []domain.LinuxDNSBinding{{SubjectID: "client", RuleID: "domestic", Group: frozen.Version}}}
	_ = reference
	program, err := CompileOpenWrtPolicyProgram(scope.TenantID, policy, model)
	if err != nil {
		t.Fatal(err)
	}
	return program, *model.DNS, frozen.Version
}

// An ordered DNS candidate list must keep the resolver set predicate and add
// the same selector group a non-DNS rule would get.
func TestOpenWrtDNSCandidatesKeepTheSetAndAddOneSelector(t *testing.T) {
	program, dns, _ := selectorDNSFixture(t)
	if len(program.Routing.Selectors) != 1 || len(program.Routing.Selectors[0].Candidates) != 2 || program.Routing.Selectors[0].Initial != 0 {
		t.Fatalf("the DNS rule did not publish its ordered candidates: %+v", program.Routing.Selectors)
	}
	group := program.Routing.Selectors[0]
	if group.Candidates[0].EgressID != "wan-a" || group.Candidates[1].EgressID != "wan-b" {
		t.Fatalf("the selector lost the policy candidate order: %+v", group.Candidates)
	}
	effective, err := OpenWrtEffectiveRouting(program)
	if err != nil {
		t.Fatal(err)
	}
	if len(effective.Routes) != 1 || effective.Routes[0].SelectorID != group.ID || effective.Routes[0].DNSSet == "" {
		t.Fatalf("the DNS route lost its set predicate or selector: %+v", effective.Routes)
	}
	fragment, err := RenderOpenWrtPolicy(program)
	if err != nil {
		t.Fatal(err)
	}
	text := string(fragment)
	// The gate order is preserved: the set predicate stays on the rule that
	// enters the selector, and the guard still carries the set membership.
	if !strings.Contains(text, "daddr @"+effective.Routes[0].DNSSet) || !strings.Contains(text, "goto "+LinuxSelectorGroupName(group.ID)) {
		t.Fatalf("the fw4 fragment lost the DNS set or the selector entry:\n%s", text)
	}
	_, classification, err := OpenWrtPolicyTransactions(program)
	if err != nil {
		t.Fatal(err)
	}
	// The classifier must keep the set membership before it enters the group:
	// a packet whose address never entered the effective set must not be
	// routed by the selected candidate alone.
	if !strings.Contains(string(classification), effective.Routes[0].DNSSet) {
		t.Fatalf("the native classifier lost the address-set reference:\n%s", classification)
	}
	// A single ordered rule is canonicalized to an empty order list, which is
	// why capacity counts distinct bound rule IDs.
	if len(dns.Routes) != 1 || len(dns.DomainGroups()) != 1 {
		t.Fatalf("the fixture did not keep one rule and one group: %+v", dns)
	}
}

// A policy above the capacity the node measured is refused, never truncated.
func TestOpenWrtDNSCapacityRefusal(t *testing.T) {
	_, dns, _ := selectorDNSFixture(t)
	if err := validateOpenWrtDNSCapacity(&dns, domain.OpenWrtDNSCapacity{}); err != nil {
		t.Fatalf("an undeclared capacity must keep the historic ceiling: %v", err)
	}
	if err := validateOpenWrtDNSCapacity(&dns, domain.OpenWrtDNSCapacity{Rules: 64, Groups: 32}); err != nil {
		t.Fatalf("the declared maximum capacity was refused: %v", err)
	}
	if err := validateOpenWrtDNSCapacity(&dns, domain.OpenWrtDNSCapacity{Rules: 1, Groups: 1}); err != nil {
		t.Fatalf("a single group inside a measured capacity of one was refused: %v", err)
	}
	// Two groups never fit a declaration of one: the excess is an explicit
	// error, not a silently dropped group.
	second, err := NewDNSDomainMatcher(domain.DNSDomainGroup{
		Version: domain.DNSGroupVersion{TenantID: dns.Scope.Node.TenantID, LibraryID: "lib", GroupID: "other", Revision: 1},
		Include: []domain.DNSDomainPattern{{Kind: domain.DNSSuffix, Name: "other.test"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	widened := dns
	widened.AdditionalGroups = []domain.DNSDomainGroup{second.Group()}
	if err := validateOpenWrtDNSCapacity(&widened, domain.OpenWrtDNSCapacity{Rules: 1, Groups: 1}); err == nil {
		t.Fatalf("a policy above the measured group capacity was accepted: %+v", widened.DomainGroups())
	}
	// The rule count uses the same declaration: a measured rule budget below
	// the ordered rules is refused rather than truncated.
	ordered := dns
	ordered.Routes = append(slices.Clone(dns.Routes), domain.LinuxDNSBinding{SubjectID: "client", RuleID: "second", Group: dns.Group.Version})
	if err := validateOpenWrtDNSCapacity(&ordered, domain.OpenWrtDNSCapacity{Rules: 1, Groups: 32}); err == nil {
		t.Fatal("a policy above the measured rule capacity was accepted")
	}
	if (domain.OpenWrtDNSCapacity{Rules: 65, Groups: 32}).Valid() {
		t.Fatal("a capacity above the compiler ceiling was accepted")
	}
	if (domain.OpenWrtDNSCapacity{Rules: 64, Groups: 33}).Valid() {
		t.Fatal("a group count above the compiler ceiling was accepted")
	}
}
