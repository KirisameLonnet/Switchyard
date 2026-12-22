package compiler

import (
	"encoding/json"
	"errors"
	"fmt"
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

func TestOpenWrtMixedDNSCIDRNarrowedSourceAndFallbackProfile(t *testing.T) {
	scope := domain.NodeRecoveryScope{TenantID: "lonnet", NodeID: "wrtdorm", NamespaceID: "root"}
	group, err := NewDNSDomainMatcher(domain.DNSDomainGroup{
		Version: domain.DNSGroupVersion{TenantID: scope.TenantID, LibraryID: "wrtdorm-dns-lib", GroupID: "claude", Revision: 1},
		Include: []domain.DNSDomainPattern{{Kind: domain.DNSSuffix, Name: "anthropic.com"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	frozen := group.Group()
	resolver := domain.DNSResolverScope{Node: scope, IngressPointID: "node", ResolverID: "dns-gate", Generation: 1}
	gate := &domain.OpenWrtDNSGate{
		Listen:            netip.MustParseAddrPort("127.0.0.1:5335"),
		Upstream:          netip.MustParseAddrPort("127.0.0.1:5355"),
		ProtectedUpstream: netip.MustParseAddrPort("127.0.0.1:5356"),
		Forwarders:        []netip.Addr{netip.MustParseAddr("127.0.0.1")},
	}
	sources := []domain.LinuxForwardBlock{
		{SubjectID: "dorm-lan", Interface: "br-lan", Source: netip.MustParsePrefix("192.168.1.0/24")},
		{SubjectID: "pve-lan", Interface: "br-lan", Source: netip.MustParsePrefix("192.168.10.0/24")},
		{SubjectID: "wg-clients", Interface: "wg0", Source: netip.MustParsePrefix("10.0.0.0/24")},
	}
	model := OpenWrtPolicyModel{
		NodeID: scope.NodeID, NamespaceID: scope.NamespaceID, OwnerTenant: scope.TenantID,
		Distribution: "ImmortalWrt", SystemVersion: "24.10.4", Target: "x86/64", NFTVersion: "1.1.1",
		Lease:                domain.OpenWrtForwardLease{LeaseID: "personal_lan", NetworkInterface: "lan"},
		ForwardingBaseDigest: strings.Repeat("a", 64), ClassifierBaseDigest: strings.Repeat("b", 64),
		Sources: sources,
		Egresses: []OpenWrtPolicyEgress{
			{Family: domain.PathIPv4, ID: "direct", LeaseID: "policy_direct", Interface: "pppoe-wan", Mark: 1 << 24, Mask: 0xff000000, Table: 10001, LookupPriority: 70, TerminalPriority: 71, MaxPacketBytes: 1420},
			{Family: domain.PathIPv4, ID: "tun2", LeaseID: "policy_tun2", Interface: "tun2", Mark: 2 << 24, Mask: 0xff000000, Table: 10002, LookupPriority: 72, TerminalPriority: 73, MaxPacketBytes: 1380},
			{Family: domain.PathIPv4, ID: "tun1", LeaseID: "policy_tun1", Interface: "tun1", Mark: 3 << 24, Mask: 0xff000000, Table: 10003, LookupPriority: 74, TerminalPriority: 75, MaxPacketBytes: 1380},
			{Family: domain.PathIPv4, ID: "claude", LeaseID: "policy_claude", Interface: "tun4", Mark: 4 << 24, Mask: 0xff000000, Table: 10007, LookupPriority: 82, TerminalPriority: 83, MaxPacketBytes: 1280},
		},
		DNS: &domain.OpenWrtDNSPolicy{
			Gate: gate, Scope: resolver, IngressDevice: "br-lan", ResponseSequence: "response", TimeoutSeconds: 120,
			ClientNetworks: []netip.Prefix{
				netip.MustParsePrefix("192.168.1.0/24"),
				netip.MustParsePrefix("192.168.10.0/24"),
				netip.MustParsePrefix("10.0.0.0/24"),
			},
			Group: frozen,
			Routes: []domain.LinuxDNSBinding{
				{SubjectID: "dorm-lan", RuleID: "claude-protected", Group: frozen.Version},
				{SubjectID: "pve-lan", RuleID: "claude-protected", Group: frozen.Version},
				{SubjectID: "wg-clients", RuleID: "claude-protected", Group: frozen.Version},
			},
		},
	}
	// Non-adjacent /24s force the interval-set ordered compiler path (>256 prefixes).
	directCIDRs := make([]netip.Prefix, 0, 260)
	directJSON := make([]string, 0, 260)
	for i := range 260 {
		octet := i
		base := "198.18"
		if i >= 256 {
			octet = i - 256
			base = "198.19"
		}
		prefix := netip.MustParsePrefix(fmt.Sprintf("%s.%d.0/25", base, octet))
		directCIDRs = append(directCIDRs, prefix)
		directJSON = append(directJSON, prefix.String())
	}
	policy := domain.Policy{
		Default: &domain.Action{Kind: domain.ActionRoute, Egress: "tun1", Alternatives: []string{"tun2", "direct"}},
		Rules: []domain.Rule{
			{ID: "claude-protected", Order: 10, Match: domain.Match{}, Action: domain.Action{Kind: domain.ActionRoute, Egress: "claude"}},
			{ID: "switch2-jp", Order: 15, Match: domain.Match{Sources: []netip.Prefix{netip.MustParsePrefix("192.168.1.171/32")}}, Action: domain.Action{Kind: domain.ActionRoute, Egress: "tun2"}},
			{ID: "direct-lists", Order: 20, Match: domain.Match{Destinations: directCIDRs}, Action: domain.Action{Kind: domain.ActionRoute, Egress: "direct"}},
		},
	}
	program, err := CompileOpenWrtPolicyProgram(scope.TenantID, policy, model)
	if err != nil {
		t.Fatalf("compile mixed OpenWrt policy with narrowed host source: %v", err)
	}
	var hostRoutes []domain.LinuxRouteSelection
	for _, route := range program.Routing.Routes {
		if route.RuleID == "switch2-jp" {
			hostRoutes = append(hostRoutes, route)
		}
	}
	if len(hostRoutes) != 1 || hostRoutes[0].SubjectID != "dorm-lan" ||
		hostRoutes[0].Source != netip.MustParseAddr("192.168.1.171") ||
		hostRoutes[0].SourceLast.IsValid() || hostRoutes[0].EgressID != "tun2" {
		t.Fatalf("expected exactly one narrowed switch2-jp route on dorm-lan: %+v", hostRoutes)
	}
	if len(program.Routing.AddressSets) == 0 {
		t.Fatalf("expected direct-lists to compile to an interval set")
	}
	fragment, err := RenderOpenWrtPolicy(program)
	if err != nil {
		t.Fatalf("render fragment: %v", err)
	}
	text := string(fragment)
	claudePos := strings.Index(text, `comment "switchyard:personal_lan:class:0"`)
	narrowPos := strings.Index(text, "ip saddr 192.168.1.171")
	directPos := strings.Index(text, `comment "switchyard:personal_lan:class:2"`)
	if claudePos < 0 || narrowPos < 0 || directPos < 0 || !(claudePos < narrowPos && narrowPos < directPos) {
		t.Fatalf("expected order claude-protected < switch2-jp < direct-lists in fragment:\n%s", text)
	}
	if !strings.Contains(text, "@sy_dns_") {
		t.Fatalf("expected claude-protected DNS set in fragment:\n%s", text)
	}

	// Verify OpenWrtDNSPreparationReferences and OpenWrtDNSPreparationModel
	// accept baseline.DNSResolver == nil when baseline.Model.DNS != nil.
	baseline := OpenWrtPolicyCapabilities{SchemaVersion: OpenWrtPolicyCapabilitiesSchema, Model: model}
	capRaw, _ := json.Marshal(baseline)
	snapshot := func(kind domain.SnapshotKind, raw []byte) domain.Snapshot {
		return domain.Snapshot{Kind: kind, Version: "v1", Digest: policyDigest(raw), Content: raw}
	}
	inputs := domain.CompilationInputs{
		TenantID:     scope.TenantID,
		Capabilities: snapshot(domain.SnapshotCapabilities, capRaw),
		Sources:      snapshot(domain.SnapshotSources, []byte(`{"schemaVersion":"switchyard.compile-rule-sources.v1","tenantId":"lonnet","sources":[]}`)),
	}
	groupRef, _ := json.Marshal(frozen.Version)
	destRaw, _ := json.Marshal(directJSON)
	intentRaw, _ := json.Marshal(map[string]any{
		"schemaVersion": "switchyard.intent.v1",
		"tenantId":      scope.TenantID,
		"defaultAction": map[string]any{"kind": "route", "egress": "tun1", "alternatives": []string{"tun2", "direct"}},
		"addressGroups": []any{},
		"rules": []any{
			map[string]any{"id": "claude-protected", "order": 10, "match": json.RawMessage(`{"destinationDomainGroups":[` + string(groupRef) + `]}`), "action": map[string]string{"kind": "route", "egress": "claude"}},
			map[string]any{"id": "switch2-jp", "order": 15, "match": map[string]any{"sources": []string{"192.168.1.171/32"}}, "action": map[string]string{"kind": "route", "egress": "tun2"}},
			map[string]any{"id": "direct-lists", "order": 20, "match": json.RawMessage(`{"destinations":` + string(destRaw) + `}`), "action": map[string]string{"kind": "route", "egress": "direct"}},
		},
	})
	refs, err := OpenWrtDNSPreparationReferences(inputs, intentRaw)
	if err != nil || !slices.Equal(refs, []domain.DNSGroupVersion{frozen.Version}) {
		t.Fatalf("expected DNS preparation refs with fallback profile: %v %v", refs, err)
	}
	job := domain.PolicyPreparationJob{Scope: scope, Baseline: inputs, Candidate: intentRaw, OpenWrtDNSGroup: &frozen}
	if _, err := OpenWrtDNSPreparationModel(job, baseline); err != nil {
		t.Fatalf("expected OpenWrtDNSPreparationModel to succeed with fallback profile and CIDR sources: %v", err)
	}
	// An unchanged DNS rule passes validateDNSForRelease (the switch2-jp rule
	// change is caught later by compileOpenWrtPolicyRelease comparing compiled programs).
	intentSnap := snapshot(domain.SnapshotIntent, intentRaw)
	analysis, err := AnalyzePolicyDraftSnapshot(scope.TenantID, intentSnap)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateDNSForRelease(analysis, OpenWrtPolicyReleaseCompiler, snapshot(domain.SnapshotCapabilities, capRaw)); err != nil {
		t.Fatalf("expected unchanged mixed DNS rule to pass validateDNSForRelease, got: %v", err)
	}
	// Bumping the DNS group revision triggers native-preparation-required.
	bumpedRaw := []byte(strings.Replace(string(intentRaw), `"revision":"1"`, `"revision":"2"`, 1))
	bumpedAnalysis, err := AnalyzePolicyDraftSnapshot(scope.TenantID, snapshot(domain.SnapshotIntent, bumpedRaw))
	if err != nil {
		t.Fatal(err)
	}
	err = validateDNSForRelease(bumpedAnalysis, OpenWrtPolicyReleaseCompiler, snapshot(domain.SnapshotCapabilities, capRaw))
	var diag CompileDiagnostic
	if !errors.As(err, &diag) || diag.Code != "native-preparation-required" {
		t.Fatalf("expected native-preparation-required when DNS group revision changes, got: %v", err)
	}

	// Partial-overlap ActionBlock inside a CIDR role must still be rejected.
	blockPolicy := domain.Policy{
		Default: &domain.Action{Kind: domain.ActionRoute, Egress: "tun1"},
		Rules: []domain.Rule{
			{ID: "block-host", Order: 10, Match: domain.Match{Sources: []netip.Prefix{netip.MustParsePrefix("192.168.1.171/32")}}, Action: domain.Action{Kind: domain.ActionBlock}},
			{ID: "direct-lists", Order: 20, Match: domain.Match{Destinations: directCIDRs}, Action: domain.Action{Kind: domain.ActionRoute, Egress: "direct"}},
		},
	}
	if _, err := CompileOpenWrtPolicyProgram(scope.TenantID, blockPolicy, model); !errors.As(err, &diag) || diag.Code != "unsupported-capability" {
		t.Fatalf("expected partial-overlap block rule to fail with unsupported-capability, got: %v", err)
	}
}

func TestValidatePolicyPreparationOpenWrtDNSGroupRoundTrip(t *testing.T) {
	snapshot := func(kind domain.SnapshotKind, raw []byte) domain.Snapshot {
		return domain.Snapshot{Kind: kind, Version: "v1", Digest: policyDigest(raw), Content: raw}
	}
	makePreparation := func(t *testing.T, model OpenWrtPolicyModel, program domain.OpenWrtPolicyProgram, previousDNS *domain.OpenWrtDNSPolicy, leases []domain.OpenWrtPolicyRouteLease, original []byte) domain.OpenWrtPolicyPreparation {
		t.Helper()
		candidate, err := BuildOpenWrtPolicyCandidateUsingLeases(program, 4, 4026531840, leases)
		if err != nil {
			t.Fatalf("build candidate: %v", err)
		}
		candidate.PreviousDNS = previousDNS
		fragment, err := RenderOpenWrtPolicy(program)
		if err != nil {
			t.Fatalf("render fragment: %v", err)
		}
		return domain.OpenWrtPolicyPreparation{
			SchemaVersion:              "switchyard.openwrt-policy-preparation.v2",
			OriginalDefinitions:        original,
			PriorForwardDigest:         strings.Repeat("c", 64),
			PriorClassifierDigest:      strings.Repeat("d", 64),
			Expected:                   domain.OpenWrtForwardBlockPrior{L3Device: "br-lan", NetworkDigest: strings.Repeat("e", 64), FirewallDigest: strings.Repeat("f", 64), DefinitionsDigest: policyDigest(original), JumpDigest: strings.Repeat("1", 64), ActiveChainDigest: model.ForwardingBaseDigest},
			ClassifierJumpDigest:       strings.Repeat("2", 64),
			ClassifierDigest:           model.ClassifierBaseDigest,
			RoutingDigest:              strings.Repeat("3", 64),
			CandidateDefinitionsDigest: policyDigest(fragment),
			CandidateFW4Digest:         strings.Repeat("4", 64),
			Candidate:                  candidate,
			DNS:                        &domain.OpenWrtDNSPreparation{ConfigFilename: "config.yaml", ConfigDigest: strings.Repeat("6", 64), OriginalDigest: strings.Repeat("7", 64), CandidateDigest: strings.Repeat("8", 64)},
		}
	}
	makeLease := func(lease domain.OpenWrtForwardLease, egress OpenWrtPolicyEgress, source netip.Addr, reply netip.Prefix, ingress string) domain.OpenWrtPolicyRouteLease {
		return domain.OpenWrtPolicyRouteLease{
			IngressNetwork: "lan",
			Path: domain.OpenWrtNativeRouteLease{
				Forward:       lease,
				EgressNetwork: egress.ID,
				IPv4:          &domain.OpenWrtPathSections{Lookup: "lookup", Terminal: "terminal", Route: "route"},
				Reply:         &domain.OpenWrtReplyPrefixes{IPv4: reply},
				Native: domain.NativeRouteLease{
					Device: 4, Inode: 4026531840, Ingress: ingress, Egress: egress.Interface,
					Mark: egress.Mark, Mask: egress.Mask, Table: egress.Table,
					LookupPriority: egress.LookupPriority, TerminalPriority: egress.TerminalPriority,
					Packets: []domain.NativeRoutePacket{{Source: source, Destination: netip.MustParseAddr("203.0.113.1"), Gateway: egress.Gateway, DeviceRoute: !egress.Gateway.IsValid()}},
				},
			},
		}
	}

	t.Run("single DNS group with gate and large address list", func(t *testing.T) {
		scope := domain.NodeRecoveryScope{TenantID: "lonnet", NodeID: "wrtdorm", NamespaceID: "root"}
		matcher, err := NewDNSDomainMatcher(domain.DNSDomainGroup{
			Version: domain.DNSGroupVersion{TenantID: scope.TenantID, LibraryID: "wrtdorm-dns-lib", GroupID: "claude-protected", Revision: 1},
			Include: []domain.DNSDomainPattern{{Kind: domain.DNSSuffix, Name: "anthropic.com"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		frozen := matcher.Group()
		frozenWithEmptyExclude := frozen
		frozenWithEmptyExclude.Exclude = []domain.DNSDomainPattern{}
		resolver := domain.DNSResolverScope{Node: scope, IngressPointID: "lan", ResolverID: "wrtdorm-dns", Generation: 1}
		gate := &domain.OpenWrtDNSGate{
			Listen:            netip.MustParseAddrPort("127.0.0.1:5335"),
			Upstream:          netip.MustParseAddrPort("127.0.0.1:5355"),
			ProtectedUpstream: netip.MustParseAddrPort("127.0.0.1:5356"),
			Forwarders:        []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		}
		sources := []domain.LinuxForwardBlock{
			{SubjectID: "dorm-lan", Interface: "br-lan", Source: netip.MustParsePrefix("192.168.1.0/24")},
		}
		egresses := []OpenWrtPolicyEgress{
			{Family: domain.PathIPv4, ID: "direct", LeaseID: "policy_direct", Interface: "pppoe-wan", Mark: 1 << 24, Mask: 0xff000000, Table: 10001, LookupPriority: 70, TerminalPriority: 71, MaxPacketBytes: 1420},
			{Family: domain.PathIPv4, ID: "tun2", LeaseID: "policy_tun2", Interface: "tun2", Mark: 2 << 24, Mask: 0xff000000, Table: 10002, LookupPriority: 72, TerminalPriority: 73, MaxPacketBytes: 1380},
			{Family: domain.PathIPv4, ID: "tun1", LeaseID: "policy_tun1", Interface: "tun1", Mark: 3 << 24, Mask: 0xff000000, Table: 10003, LookupPriority: 74, TerminalPriority: 75, MaxPacketBytes: 1380},
			{Family: domain.PathIPv4, ID: "claude", LeaseID: "policy_claude", Interface: "tun4", Mark: 4 << 24, Mask: 0xff000000, Table: 10007, LookupPriority: 82, TerminalPriority: 83, MaxPacketBytes: 1280},
		}
		lease := domain.OpenWrtForwardLease{LeaseID: "personal_lan", NetworkInterface: "lan"}
		oldModel := OpenWrtPolicyModel{
			NodeID: scope.NodeID, NamespaceID: scope.NamespaceID, OwnerTenant: scope.TenantID,
			Distribution: "ImmortalWrt", SystemVersion: "24.10.4", Target: "x86/64", NFTVersion: "1.1.1",
			Lease: lease, ForwardingBaseDigest: strings.Repeat("a", 64), ClassifierBaseDigest: strings.Repeat("b", 64),
			Sources: sources, Egresses: egresses,
			DNS: &domain.OpenWrtDNSPolicy{
				Gate: gate, Scope: resolver, IngressDevice: "br-lan", ResponseSequence: "main_sequence", TimeoutSeconds: 3600,
				ClientNetworks: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
				Group:          frozen,
				Routes:         []domain.LinuxDNSBinding{{SubjectID: "dorm-lan", RuleID: "claude-protected", Group: frozen.Version}},
			},
		}
		directJSON := make([]string, 0, 260)
		for i := range 260 {
			octet := i
			base := "198.18"
			if i >= 256 {
				octet = i - 256
				base = "198.19"
			}
			directJSON = append(directJSON, fmt.Sprintf("%s.%d.0/25", base, octet))
		}
		groupRef, _ := json.Marshal(frozen.Version)
		destRaw, _ := json.Marshal(directJSON)
		intentRaw, _ := json.Marshal(map[string]any{
			"schemaVersion": "switchyard.intent.v1",
			"tenantId":      scope.TenantID,
			"defaultAction": map[string]any{"kind": "route", "egress": "tun1", "alternatives": []string{"tun2", "direct"}},
			"addressGroups": []any{},
			"rules": []any{
				map[string]any{"id": "claude-protected", "order": 10, "match": json.RawMessage(`{"destinationDomainGroups":[` + string(groupRef) + `]}`), "action": map[string]string{"kind": "route", "egress": "claude"}},
				map[string]any{"id": "direct-lists", "order": 20, "match": json.RawMessage(`{"destinations":` + string(destRaw) + `}`), "action": map[string]string{"kind": "route", "egress": "direct"}},
				map[string]any{"id": "switch2-jp", "order": 30, "match": map[string]any{"sources": []string{"192.168.1.171/32"}, "destinations": []string{"203.0.113.0/24"}}, "action": map[string]string{"kind": "route", "egress": "tun2"}},
			},
		})
		oldCaps := OpenWrtPolicyCapabilities{SchemaVersion: OpenWrtPolicyCapabilitiesSchema, Model: oldModel}
		oldCapRaw, _ := json.Marshal(oldCaps)
		var decodedOld OpenWrtPolicyCapabilities
		if err := json.Unmarshal(oldCapRaw, &decodedOld); err != nil {
			t.Fatal(err)
		}
		inputs := domain.CompilationInputs{
			TenantID:     scope.TenantID,
			Capabilities: snapshot(domain.SnapshotCapabilities, oldCapRaw),
			Sources:      snapshot(domain.SnapshotSources, []byte(`{"schemaVersion":"switchyard.compile-rule-sources.v1","tenantId":"lonnet","sources":[]}`)),
		}
		job := domain.PolicyPreparationJob{
			Scope: scope, BaseRevision: 1, Baseline: inputs, Candidate: intentRaw,
			OpenWrtDNSGroup: &frozenWithEmptyExclude,
		}
		preparedModel, err := OpenWrtDNSPreparationModel(job, decodedOld)
		if err != nil {
			t.Fatalf("OpenWrtDNSPreparationModel: %v", err)
		}
		resolved, err := ResolvePreparationIntent(job)
		if err != nil {
			t.Fatalf("ResolvePreparationIntent: %v", err)
		}
		program, err := CompileOpenWrtPolicyProgram(scope.TenantID, resolved.Policy, preparedModel)
		if err != nil {
			t.Fatalf("CompileOpenWrtPolicyProgram: %v", err)
		}
		var leases []domain.OpenWrtPolicyRouteLease
		for _, egress := range egresses {
			leases = append(leases, makeLease(lease, egress, netip.MustParseAddr("192.168.1.171"), netip.MustParsePrefix("192.168.1.0/24"), "br-lan"))
		}
		prep := makePreparation(t, preparedModel, program, decodedOld.Model.DNS, leases, []byte("chain swy_personal_lan {}\n"))
		nextRaw, err := json.Marshal(OpenWrtPolicyCapabilities{
			SchemaVersion: OpenWrtPolicyCapabilitiesSchema,
			Model:         preparedModel,
			Preparation:   prep,
		})
		if err != nil {
			t.Fatal(err)
		}
		if !ValidatePolicyPreparation(job, nextRaw) {
			t.Fatal("ValidatePolicyPreparation rejected valid single-DNS-group OpenWrt capabilities after JSON round-trip")
		}
		inventory := []byte(`{"schemaVersion":"switchyard.compile-inventory.v1","complete":true,"ingress":[{"tenantId":"lonnet","subjectId":"dorm-lan","nodeId":"wrtdorm","namespaceId":"root","interface":"br-lan","sources":["192.168.1.0/24"]}]}`)
		snapshots := []domain.Snapshot{
			snapshot(domain.SnapshotIntent, intentRaw),
			snapshot(domain.SnapshotInventory, inventory),
			snapshot(domain.SnapshotCapabilities, nextRaw),
			inputs.Sources,
		}
		artifact, planHash, err := CompileArtifact(scope.TenantID, OpenWrtPolicyReleaseCompiler, snapshots)
		if err != nil || len(artifact) == 0 || planHash == "" {
			t.Fatalf("CompileArtifact failed for single-DNS-group round-tripped capabilities: %v (hash=%q)", err, planHash)
		}
	})

	t.Run("two DNS groups round-trip", func(t *testing.T) {
		scope := domain.NodeRecoveryScope{TenantID: "lonnet", NodeID: "wrtdorm", NamespaceID: "root"}
		makeGroup := func(id string) domain.DNSDomainGroup {
			t.Helper()
			group, err := NewDNSDomainMatcher(domain.DNSDomainGroup{
				Version: domain.DNSGroupVersion{TenantID: scope.TenantID, LibraryID: "wrtdorm-dns-lib", GroupID: id, Revision: 1},
				Include: []domain.DNSDomainPattern{{Kind: domain.DNSSuffix, Name: id + ".test"}},
			})
			if err != nil {
				t.Fatal(err)
			}
			return group.Group()
		}
		first, second := makeGroup("first"), makeGroup("second")
		resolver := domain.DNSResolverScope{Node: scope, IngressPointID: "lan", ResolverID: "wrtdorm-dns", Generation: 1}
		gate := &domain.OpenWrtDNSGate{
			Listen:            netip.MustParseAddrPort("127.0.0.1:5335"),
			Upstream:          netip.MustParseAddrPort("127.0.0.1:5355"),
			ProtectedUpstream: netip.MustParseAddrPort("127.0.0.1:5356"),
			Forwarders:        []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		}
		lease := domain.OpenWrtForwardLease{LeaseID: "personal_lan", NetworkInterface: "lan"}
		sources := []domain.LinuxForwardBlock{{SubjectID: "client", Interface: "br-lan", Source: netip.MustParsePrefix("192.168.1.42/32")}}
		egresses := []OpenWrtPolicyEgress{
			{Family: domain.PathIPv4, ID: "tun1", LeaseID: "policy_tun1", Interface: "tun1", Mark: 1 << 24, Mask: 0xff000000, Table: 10001, LookupPriority: 70, TerminalPriority: 71, MaxPacketBytes: 1380},
			{Family: domain.PathIPv4, ID: "tun2", LeaseID: "policy_tun2", Interface: "tun2", Mark: 2 << 24, Mask: 0xff000000, Table: 10002, LookupPriority: 72, TerminalPriority: 73, MaxPacketBytes: 1380},
		}
		firstRef, _ := json.Marshal(first.Version)
		secondRef, _ := json.Marshal(second.Version)
		intentRaw, _ := json.Marshal(map[string]any{
			"schemaVersion": "switchyard.intent.v1",
			"tenantId":      scope.TenantID,
			"defaultAction": map[string]string{"kind": "block"},
			"addressGroups": []any{},
			"rules": []any{
				map[string]any{"id": "first", "order": 10, "match": json.RawMessage(`{"destinations":["203.0.113.20/32"],"destinationDomainGroups":[` + string(firstRef) + `]}`), "action": map[string]string{"kind": "route", "egress": "tun1"}},
				map[string]any{"id": "second", "order": 20, "match": json.RawMessage(`{"destinations":["203.0.113.20/32"],"destinationDomainGroups":[` + string(secondRef) + `]}`), "action": map[string]string{"kind": "route", "egress": "tun2"}},
			},
		})
		oldModel := OpenWrtPolicyModel{
			NodeID: scope.NodeID, NamespaceID: scope.NamespaceID, OwnerTenant: scope.TenantID,
			Distribution: "ImmortalWrt", SystemVersion: "24.10.4", Target: "x86/64", NFTVersion: "1.1.1",
			Lease: lease, ForwardingBaseDigest: strings.Repeat("a", 64), ClassifierBaseDigest: strings.Repeat("b", 64),
			Sources: sources, Egresses: egresses,
		}
		profile := &domain.OpenWrtDNSResolverProfile{Gate: gate, Scope: resolver, IngressDevice: "br-lan", ResponseSequence: "main_sequence", TimeoutSeconds: 3600}
		oldCapRaw, _ := json.Marshal(OpenWrtPolicyCapabilities{SchemaVersion: OpenWrtPolicyCapabilitiesSchema, Model: oldModel, DNSResolver: profile})
		var decodedOld OpenWrtPolicyCapabilities
		if err := json.Unmarshal(oldCapRaw, &decodedOld); err != nil {
			t.Fatal(err)
		}
		inputs := domain.CompilationInputs{
			TenantID:     scope.TenantID,
			Capabilities: snapshot(domain.SnapshotCapabilities, oldCapRaw),
			Sources:      snapshot(domain.SnapshotSources, []byte(`{"schemaVersion":"switchyard.compile-rule-sources.v1","tenantId":"lonnet","sources":[]}`)),
		}
		job := domain.PolicyPreparationJob{
			Scope: scope, Baseline: inputs, Candidate: intentRaw,
			OpenWrtDNSGroup: &first, OpenWrtDNSAdditionalGroups: []domain.DNSDomainGroup{second},
		}
		preparedModel, err := OpenWrtDNSPreparationModel(job, decodedOld)
		if err != nil {
			t.Fatalf("OpenWrtDNSPreparationModel: %v", err)
		}
		resolved, err := ResolvePreparationIntent(job)
		if err != nil {
			t.Fatalf("ResolvePreparationIntent: %v", err)
		}
		program, err := CompileOpenWrtPolicyProgram(scope.TenantID, resolved.Policy, preparedModel)
		if err != nil {
			t.Fatalf("CompileOpenWrtPolicyProgram: %v", err)
		}
		var leases []domain.OpenWrtPolicyRouteLease
		for _, egress := range egresses {
			leases = append(leases, makeLease(lease, egress, netip.MustParseAddr("192.168.1.42"), netip.MustParsePrefix("192.168.1.0/24"), "br-lan"))
		}
		prep := makePreparation(t, preparedModel, program, nil, leases, []byte("chain swy_personal_lan {}\n"))
		nextRaw, err := json.Marshal(OpenWrtPolicyCapabilities{
			SchemaVersion: OpenWrtPolicyCapabilitiesSchema,
			Model:         preparedModel,
			Preparation:   prep,
			DNSResolver:   profile,
		})
		if err != nil {
			t.Fatal(err)
		}
		if !ValidatePolicyPreparation(job, nextRaw) {
			t.Fatal("ValidatePolicyPreparation rejected valid two-DNS-group OpenWrt capabilities after JSON round-trip")
		}
		inventory := []byte(`{"schemaVersion":"switchyard.compile-inventory.v1","complete":true,"ingress":[{"tenantId":"lonnet","subjectId":"client","nodeId":"wrtdorm","namespaceId":"root","interface":"br-lan","sources":["192.168.1.42/32"]}]}`)
		snapshots := []domain.Snapshot{
			snapshot(domain.SnapshotIntent, intentRaw),
			snapshot(domain.SnapshotInventory, inventory),
			snapshot(domain.SnapshotCapabilities, nextRaw),
			inputs.Sources,
		}
		artifact, planHash, err := CompileArtifact(scope.TenantID, OpenWrtPolicyReleaseCompiler, snapshots)
		if err != nil || len(artifact) == 0 || planHash == "" {
			t.Fatalf("CompileArtifact failed for two-DNS-group round-tripped capabilities: %v (hash=%q)", err, planHash)
		}
	})
}
