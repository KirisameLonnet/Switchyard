package compiler

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func selectorEgresses() []LinuxDevicePolicyEgress {
	return []LinuxDevicePolicyEgress{
		{ID: "direct", LeaseID: "direct", Interface: "eth1", Family: domain.PathIPv4, Gateway: netip.MustParseAddr("198.51.100.1"),
			Slot: domain.LinuxMeshSlot{Mark: 0x01000000, Mask: 0xff000000, Table: 10001, LookupPriority: 80, TerminalPriority: 81}, MaxPacketBytes: 1380},
		{ID: "proxy", LeaseID: "proxy", Interface: "tun0", Family: domain.PathIPv4, Gateway: netip.MustParseAddr("172.19.0.2"),
			Slot: domain.LinuxMeshSlot{Mark: 0x02000000, Mask: 0xff000000, Table: 10002, LookupPriority: 82, TerminalPriority: 83}, MaxPacketBytes: 1380},
	}
}

// compileSelectorDevicePolicy exercises the v2 opt-in directly: the v1 entry
// point keeps fixed choices, so only a selector-capability release publishes
// groups.
func compileSelectorDevicePolicy(t *testing.T, deployment DevicePolicyDeployment, model LinuxDevicePolicyModel) domain.LinuxRoutedProgram {
	t.Helper()
	exits, err := linuxDeviceEgresses(model)
	if err != nil {
		t.Fatal(err)
	}
	sources := make([]domain.LinuxForwardBlock, 0, len(deployment.manifest.Roles))
	for _, role := range deployment.manifest.Roles {
		for _, address := range role.Sources {
			sources = append(sources, domain.LinuxForwardBlock{SubjectID: domain.RoleBindingResourceID(role.Version.Intent.Subject),
				Interface: role.NativeDevice, Source: address})
		}
	}
	program, err := lowerLinuxDevicePolicy(model, sources, exits, "", true, func(source domain.LinuxForwardBlock) domain.Policy {
		return deployment.policies[source.SubjectID]
	})
	if err != nil {
		t.Fatal(err)
	}
	return program
}

func selectorIntent(t *testing.T) string {
	return strings.Replace(testDomesticDevicePolicy, `"action":{"kind":"route","egress":"direct"}`, `"action":{"kind":"route","egress":"direct","alternatives":["proxy"]}`, 1)
}

func TestDevicePolicyPreinstallsEveryCandidate(t *testing.T) {
	lan := devicePolicyFixture(t, domain.InventoryLinuxNetlink, "lan", "eth2", "same-device", "domestic", selectorIntent(t))
	deployment, err := ComposeDevicePolicyDeployment(devicePolicyTestNode, []DevicePolicyBinding{lan}, nil)
	if err != nil {
		t.Fatal(err)
	}
	model := LinuxDevicePolicyModel{Scope: devicePolicyTestNode, NFTVersion: "1.1.7",
		Prerouting: domain.LinuxRouteChain{Table: "owned", Chain: "classify", LeaseID: "classify", BaseDigest: strings.Repeat("a", 64)},
		Forwarding: domain.LinuxRouteChain{Table: "owned", Chain: "guard", LeaseID: "guard", BaseDigest: strings.Repeat("b", 64)},
		Sources:    []domain.LinuxForwardBlock{{SubjectID: "observed-lan", Interface: lan.NativeDevice, Source: lan.Sources[0]}},
		Egresses:   selectorEgresses(), Destinations: *deployment.Manifest().Destinations}
	program := compileSelectorDevicePolicy(t, deployment, model)
	if len(program.Selectors) != 1 {
		t.Fatalf("expected one policy group, got %d", len(program.Selectors))
	}
	group := program.Selectors[0]
	if len(group.Candidates) != 2 || group.Initial != 0 {
		t.Fatalf("expected both candidates with the primary initially selected: %+v", group)
	}
	if group.Candidates[0].Mark != 0x01000000 || group.Candidates[1].Mark != 0x02000000 ||
		group.Candidates[0].Table != 10001 || group.Candidates[1].Table != 10002 {
		t.Fatal("candidate marks or dedicated tables were not preinstalled")
	}
	for _, route := range program.Routes {
		if route.SelectorID != group.ID {
			t.Fatal("a route of the policy group is not bound to its selector")
		}
	}
	// Every candidate has a forwarding guard, so a switch needs no recompile.
	forward, pre, err := RenderLinuxHostRouteNFT(program)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"eth1", "tun0"} {
		if !bytes.Contains(forward, []byte(`"`+name+`"`)) {
			t.Fatalf("forwarding guard for %s is missing", name)
		}
	}
	if !bytes.Contains(pre, []byte(`"`+LinuxSelectorGroupName(group.ID)+`"`)) || !bytes.Contains(pre, []byte(`"goto"`)) {
		t.Fatal("the policy group is not entered with a goto verdict")
	}
	structure, err := LinuxSelectorJSON(group, program.Prerouting.Table)
	if err != nil {
		t.Fatal(err)
	}
	for _, chain := range []string{LinuxSelectorGroupName(group.ID), LinuxSelectorChainName(group.ID, 0), LinuxSelectorChainName(group.ID, 1)} {
		if !bytes.Contains(structure, []byte(`"`+chain+`"`)) {
			t.Fatalf("selector structure does not preinstall %s", chain)
		}
	}
	if !bytes.Contains(structure, []byte(`"ct"`)) || !bytes.Contains(structure, []byte(`"vmap"`)) {
		t.Fatal("selector structure lacks the conntrack pin or the verdict map")
	}
}

func TestDevicePolicyAllCandidatesUnavailableBlocks(t *testing.T) {
	lan := devicePolicyFixture(t, domain.InventoryLinuxNetlink, "lan", "eth2", "same-device", "domestic", selectorIntent(t))
	deployment, err := ComposeDevicePolicyDeployment(devicePolicyTestNode, []DevicePolicyBinding{lan}, nil)
	if err != nil {
		t.Fatal(err)
	}
	egresses := selectorEgresses()
	for index := range egresses {
		egresses[index].Unavailable = true
	}
	model := LinuxDevicePolicyModel{Scope: devicePolicyTestNode, NFTVersion: "1.1.7",
		Prerouting: domain.LinuxRouteChain{Table: "owned", Chain: "classify", LeaseID: "classify", BaseDigest: strings.Repeat("a", 64)},
		Forwarding: domain.LinuxRouteChain{Table: "owned", Chain: "guard", LeaseID: "guard", BaseDigest: strings.Repeat("b", 64)},
		Sources:    []domain.LinuxForwardBlock{{SubjectID: "observed-lan", Interface: lan.NativeDevice, Source: lan.Sources[0]}},
		Egresses:   egresses, Destinations: *deployment.Manifest().Destinations}
	program := compileSelectorDevicePolicy(t, deployment, model)
	if len(program.Selectors) != 0 || len(program.Routes) != 0 {
		t.Fatalf("all-unavailable candidates must not publish a route: %+v", program.Selectors)
	}
	if len(program.UnavailableEgresses) != 2 {
		t.Fatalf("both unavailable candidates need an empty-table proof: %+v", program.UnavailableEgresses)
	}
	forward, pre, err := RenderLinuxHostRouteNFT(program)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(forward, []byte(`"drop"`)) || bytes.Contains(pre, []byte(`"goto"`)) {
		t.Fatal("all-unavailable candidates must stay in the managed block")
	}
	if bytes.Contains(forward, []byte(`"rt"`)) {
		t.Fatal("managed block must not consult a main-table default route")
	}
}

func TestSelectorRejectsUnapprovedPositions(t *testing.T) {
	group := domain.LinuxSelectorGroup{ID: "0123456789abcdef", Family: domain.PathIPv4, Initial: 0,
		Candidates: []domain.LinuxSelectorCandidate{
			{Position: 0, EgressID: "direct", LeaseID: "direct", Interface: "eth1", Gateway: netip.MustParseAddr("198.51.100.1"), Mark: 1, Mask: 0xff, Table: 10001},
			{Position: 1, EgressID: "proxy", LeaseID: "proxy", Interface: "tun0", Gateway: netip.MustParseAddr("172.19.0.2"), Mark: 2, Mask: 0xff, Table: 10002},
		}}
	if _, ok := LinuxSelectorElement(group, 2, "owned"); ok {
		t.Fatal("out-of-range position was accepted")
	}
	if _, err := LinuxSelectorSwitchJSON(group, 7, "owned"); err == nil {
		t.Fatal("out-of-range switch rendered")
	}
	entries, ok := LinuxSelectorElement(group, 1, "owned")
	if !ok || len(entries) != 2 {
		t.Fatalf("approved position must render a single atomic element switch: %+v", entries)
	}
	raw, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"delete"`)) || !bytes.Contains(raw, []byte(`swy_c_0123456789abcdef_1`)) {
		t.Fatalf("switch does not replace the approved element: %s", raw)
	}
}

func TestSelectorGroupIdentityFollowsCandidateOrder(t *testing.T) {
	first := hostSelectorID([]string{"direct", "proxy"}, 32)
	reversed := hostSelectorID([]string{"proxy", "direct"}, 32)
	six := hostSelectorID([]string{"direct", "proxy"}, 128)
	if first == reversed || first == six {
		t.Fatal("group identity ignored candidate order or address family")
	}
	if len(first) != 16 {
		t.Fatal("group identity is not a native-name-safe digest")
	}
}

func TestDevicePolicySelectorReleasePublishesApprovedCandidates(t *testing.T) {
	scope := devicePolicyTestNode
	address := netip.MustParsePrefix("192.0.2.10/32")
	lan := devicePolicyFixture(t, domain.InventoryLinuxNetlink, "lan", "eth2", "same-device", "domestic", selectorIntent(t))
	deployment, err := ComposeDevicePolicyDeployment(scope, []DevicePolicyBinding{lan}, nil)
	if err != nil {
		t.Fatal(err)
	}
	capabilities := LinuxDevicePolicyCapabilities{SchemaVersion: LinuxDevicePolicySelectorCapabilitiesSchema, ReturnTable: 254,
		DirectReplies: []LinuxDevicePolicyReply{{"eth2", netip.MustParsePrefix("192.0.2.0/24")}},
		Model: LinuxDevicePolicyModel{Scope: scope, NFTVersion: "1.1.7",
			Prerouting:   domain.LinuxRouteChain{Table: "owned", Chain: "classify", LeaseID: "classify", BaseDigest: strings.Repeat("a", 64)},
			Forwarding:   domain.LinuxRouteChain{Table: "owned", Chain: "guard", LeaseID: "guard", BaseDigest: strings.Repeat("b", 64)},
			Destinations: *deployment.Manifest().Destinations,
			Sources:      []domain.LinuxForwardBlock{{SubjectID: "observer", Interface: "eth2", Source: address}},
			Egresses: []LinuxDevicePolicyEgress{
				{ID: "direct", LeaseID: "direct", Interface: "eth1", Family: domain.PathIPv4, Gateway: netip.MustParseAddr("198.51.100.1"),
					Slot: domain.LinuxMeshSlot{Mark: 0x01000000, Mask: 0xff000000, Table: 10001, LookupPriority: 80, TerminalPriority: 81}, MaxPacketBytes: 1380},
				{ID: "proxy", LeaseID: "proxy", Interface: "tun0", Family: domain.PathIPv4, Gateway: netip.MustParseAddr("172.19.0.2"),
					Slot: domain.LinuxMeshSlot{Mark: 0x02000000, Mask: 0xff000000, Table: 10002, LookupPriority: 82, TerminalPriority: 83}, MaxPacketBytes: 1380},
			}}}
	inventory := compileInventory{SchemaVersion: InventoryCompileSchema, Complete: true, Ingress: []compileIngress{
		{TenantID: scope.TenantID, NodeID: scope.NodeID, NamespaceID: scope.NamespaceID, Interface: "eth2", SubjectID: "device", Sources: []netip.Prefix{address}}}}
	intent := strings.Replace(testDomesticDevicePolicy, `"sources":["10.64.10.11/32"]`, `"sources":["192.0.2.10/32"]`, 1)
	intent = strings.Replace(intent, `"egress":"direct"}`, `"egress":"direct","alternatives":["proxy"]}`, 1)
	capability, _ := json.Marshal(capabilities)
	ingress, _ := json.Marshal(inventory)
	raw, hash, err := CompileArtifact(scope.TenantID, LinuxDevicePolicySelectorReleaseCompiler, []domain.Snapshot{
		snapshot(domain.SnapshotIntent, "v1", intent),
		snapshot(domain.SnapshotCapabilities, "v1", string(capability)),
		snapshot(domain.SnapshotInventory, "v1", string(ingress)),
		snapshot(domain.SnapshotSources, "v1", `{"schemaVersion":"switchyard.compile-rule-sources.v1","tenantId":"tenant","sources":[]}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	release, err := verifyMixedRouteArtifactV2(raw, scope.TenantID, hash)
	if err != nil {
		t.Fatal(err)
	}
	if release.SchemaVersion != LinuxDevicePolicySelectorPlanSchema || len(release.Linux) != 1 ||
		len(release.Linux[0].Program.Selectors) != 1 || release.Linux[0].Program.Selectors[0].Initial != 0 {
		t.Fatalf("the v2 release does not publish the approved candidates: %s", raw)
	}
	// The v1 profile still compiles without selectors, so old artifacts and
	// old enrolled node profiles keep their fixed egress choice.
	v1Capability := capabilities
	v1Capability.SchemaVersion = LinuxDevicePolicyCapabilitiesSchema
	oldCapability, _ := json.Marshal(v1Capability)
	oldRaw, oldHash, err := CompileArtifact(scope.TenantID, LinuxDevicePolicyReleaseCompiler, []domain.Snapshot{
		snapshot(domain.SnapshotIntent, "v1", intent),
		snapshot(domain.SnapshotCapabilities, "v1", string(oldCapability)),
		snapshot(domain.SnapshotInventory, "v1", string(ingress)),
		snapshot(domain.SnapshotSources, "v1", `{"schemaVersion":"switchyard.compile-rule-sources.v1","tenantId":"tenant","sources":[]}`),
	})
	if err != nil {
		t.Fatalf("the v1 release no longer compiles: %v", err)
	}
	oldRelease, err := verifyMixedRouteArtifactV2(oldRaw, scope.TenantID, oldHash)
	if err != nil || oldRelease.SchemaVersion != LinuxDevicePolicyPlanSchema || len(oldRelease.Linux[0].Program.Selectors) != 0 {
		t.Fatalf("the v1 release changed shape: %v", err)
	}
}

func hostSelectorFixture(t *testing.T, states ...string) (hostRouteFlow, []hostEgressCapability) {
	t.Helper()
	egresses := []hostEgressCapability{
		{ID: "direct", LeaseID: "direct", Interface: "eth1", RoutingContextID: "table-1", Gateway: netip.MustParseAddr("198.51.100.1"),
			Mark: 0x01000000, Mask: 0xff000000, Table: 4001, LookupPriority: 80, TerminalPriority: 81, State: states[0]},
		{ID: "proxy", LeaseID: "proxy", Interface: "tun0", RoutingContextID: "table-2", Gateway: netip.MustParseAddr("172.19.0.2"),
			Mark: 0x02000000, Mask: 0xff000000, Table: 4002, LookupPriority: 82, TerminalPriority: 83, State: states[1]},
	}
	flow := hostRouteFlow{subject: "role", rule: "global", egress: "direct", alternatives: []string{"proxy"},
		ingress: "lan", source: netip.MustParseAddr("192.0.2.10"), destination: netip.MustParseAddr("203.0.113.9")}
	return flow, egresses
}

func TestHostSelectorPicksInitialApprovedCandidate(t *testing.T) {
	flow, egresses := hostSelectorFixture(t, hostEgressUnavailable, hostEgressAvailable)
	group, selected, err := hostSelectorPicks(flow, egresses)
	if err != nil || !selected {
		t.Fatalf("selector was not published: %v", err)
	}
	if len(group.Candidates) != 2 || group.Initial != 1 || group.Candidates[1].EgressID != "proxy" {
		t.Fatalf("the initial position is not the first available candidate: %+v", group)
	}
	if !validLinuxSelector(group, 32) {
		t.Fatal("the published group is not valid")
	}
	// Both candidates stay preinstalled: switching to the currently
	// unavailable one is a dataplane decision, not a recompile.
	if group.Candidates[0].Table != 4001 || group.Candidates[1].Table != 4002 {
		t.Fatal("an unavailable candidate lost its dedicated table")
	}

	flow, egresses = hostSelectorFixture(t, hostEgressUnavailable, hostEgressUnavailable)
	group, selected, err = hostSelectorPicks(flow, egresses)
	if err != nil || selected || len(group.Candidates) != 0 {
		t.Fatalf("an all-unavailable group must not publish a selector: %v", err)
	}
	flow, egresses = hostSelectorFixture(t, hostEgressUnknown, hostEgressAvailable)
	if _, _, err := hostSelectorPicks(flow, egresses); err == nil {
		t.Fatal("an unknown candidate was accepted")
	}
}

func TestHostSelectorSingleChoiceStaysFixed(t *testing.T) {
	flow, egresses := hostSelectorFixture(t, hostEgressAvailable, hostEgressAvailable)
	flow.alternatives = nil
	if group, selected, err := hostSelectorPicks(flow, egresses); err != nil || selected || len(group.Candidates) != 0 {
		t.Fatalf("a single choice must stay a fixed route: %v", err)
	}
}

func assertSelectorConstantOrJSON(t *testing.T, raw []byte) {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var doc any
	if err := decoder.Decode(&doc); err != nil {
		t.Fatalf("decode selector json: %v", err)
	}
	count := 0
	var walk func(node any)
	walk = func(node any) {
		switch value := node.(type) {
		case map[string]any:
			if operands, ok := value["|"]; ok {
				list, ok := operands.([]any)
				if !ok || len(list) != 2 {
					t.Fatalf("invalid bitwise OR expression: %#v", operands)
				}
				if _, ok := list[1].(json.Number); !ok {
					t.Fatalf("bitwise OR RHS must be a constant number, got %T (%#v)", list[1], list[1])
				}
				count++
			}
			for _, child := range value {
				walk(child)
			}
		case []any:
			for _, child := range value {
				walk(child)
			}
		}
	}
	walk(doc)
	if count == 0 {
		t.Fatalf("expected at least one bitwise OR expression in selector JSON: %s", raw)
	}
}

func assertSelectorConstantOrText(t *testing.T, fragment string) {
	t.Helper()
	if strings.Contains(fragment, "| (ct mark") || strings.Contains(fragment, "| (meta mark") {
		t.Fatalf("selector text contains non-constant bitwise OR RHS:\n%s", fragment)
	}
	count := 0
	for line := range strings.SplitSeq(fragment, "\n") {
		for rest := line; ; {
			_, after, found := strings.Cut(rest, " | ")
			if !found {
				break
			}
			count++
			after = strings.TrimSpace(after)
			if !strings.HasPrefix(after, "0x") && !strings.HasPrefix(after, "0X") {
				t.Fatalf("selector text bitwise OR RHS is not a hex constant in %q", line)
			}
			rest = after
		}
	}
	if count == 0 {
		t.Fatalf("expected at least one bitwise OR expression in selector text:\n%s", fragment)
	}
}

func TestSelectorRenderingBlocksWhenMapIsEmpty(t *testing.T) {
	group := domain.LinuxSelectorGroup{ID: "0123456789abcdef", Family: domain.PathIPv4, Initial: 1,
		Candidates: []domain.LinuxSelectorCandidate{
			{Position: 0, EgressID: "direct", LeaseID: "direct", Interface: "eth1", Gateway: netip.MustParseAddr("198.51.100.1"), Mark: 0x01000000, Mask: 0xff000000, Table: 4001},
			{Position: 1, EgressID: "proxy", LeaseID: "proxy", Interface: "tun0", Gateway: netip.MustParseAddr("172.19.0.2"), Mark: 0x02000000, Mask: 0xff000000, Table: 4002},
		}}
	// The verdict map and the block are separate rules: a single rule with
	// `vmap ... drop` lets the kernel accept the packet when the map has no
	// element, so an all-unavailable group would leak instead of blocking.
	var rules []string
	for _, item := range selectorDefinitions(group, "owned") {
		entry, _ := item.(map[string]any)
		outer, _ := entry["add"].(map[string]any)
		rule, _ := outer["rule"].(map[string]any)
		if rule == nil || rule["chain"] != LinuxSelectorGroupName(group.ID) {
			continue
		}
		raw, err := json.Marshal(rule["expr"])
		if err != nil {
			t.Fatal(err)
		}
		rules = append(rules, string(raw))
	}
	wantRules := len(group.Candidates) + 2
	if len(rules) != wantRules {
		t.Fatalf("the group chain does not have %d restore, map and block rules (got %d): %v", wantRules, len(rules), rules)
	}
	for index, candidate := range group.Candidates {
		if !strings.Contains(rules[index], `"ct"`) || !strings.Contains(rules[index], `"return"`) ||
			!strings.Contains(rules[index], fmt.Sprintf(`"right":%d`, candidate.Mark)) {
			t.Fatalf("the group chain restore rule %d does not match candidate mark %#x: %s", index, candidate.Mark, rules[index])
		}
	}
	mapRule := rules[len(group.Candidates)]
	blockRule := rules[len(group.Candidates)+1]
	if !strings.Contains(mapRule, `"vmap"`) || strings.Contains(mapRule, `"drop"`) {
		t.Fatalf("the verdict-map rule must not carry its own drop: %s", mapRule)
	}
	if strings.TrimSpace(blockRule) != `[{"drop":null}]` {
		t.Fatalf("the group chain does not end in an unconditional block: %s", blockRule)
	}
	renderedJSON, err := LinuxSelectorJSON(group, "owned")
	if err != nil {
		t.Fatal(err)
	}
	assertSelectorConstantOrJSON(t, renderedJSON)
	renderedText, err := LinuxSelectorText(group, "fw4")
	if err != nil {
		t.Fatal(err)
	}
	assertSelectorConstantOrText(t, string(renderedText))
}

func TestOpenWrtSelectorFragmentPreinstallsAllCandidates(t *testing.T) {
	group := domain.LinuxSelectorGroup{ID: "0123456789abcdef", Family: domain.PathIPv4, Initial: 1,
		Candidates: []domain.LinuxSelectorCandidate{
			{Position: 0, EgressID: "direct", LeaseID: "direct", Interface: "wan", Gateway: netip.MustParseAddr("198.51.100.1"), Mark: 0x01000000, Mask: 0xff000000, Table: 4001},
			{Position: 1, EgressID: "proxy", LeaseID: "proxy", Interface: "tun0", Gateway: netip.MustParseAddr("172.19.0.2"), Mark: 0x02000000, Mask: 0xff000000, Table: 4002},
		}}
	text, err := LinuxSelectorText(group, "fw4")
	if err != nil {
		t.Fatal(err)
	}
	fragment := string(text)
	for _, want := range []string{"chain " + LinuxSelectorGroupName(group.ID), "chain " + LinuxSelectorChainName(group.ID, 0),
		"chain " + LinuxSelectorChainName(group.ID, 1), "map " + LinuxSelectorMapName(group.ID),
		"elements = { 0 : goto " + LinuxSelectorChainName(group.ID, 1) + " }",
		"ct state new ct mark set", "vmap @", "\tdrop\n"} {
		if !strings.Contains(fragment, want) {
			t.Fatalf("the fw4 fragment lacks %q:\n%s", want, fragment)
		}
	}
	assertSelectorConstantOrText(t, fragment)
	renderedJSON, err := LinuxSelectorJSON(group, "fw4")
	if err != nil {
		t.Fatal(err)
	}
	assertSelectorConstantOrJSON(t, renderedJSON)
	targets := strings.Count(fragment, "goto ")
	if targets != 1 {
		t.Fatalf("the fragment names more than one element target: %d", targets)
	}
	switched, err := LinuxSelectorSwitchText(group, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(switched), "delete element inet fw4 "+LinuxSelectorMapName(group.ID)+" { 0 }") ||
		!strings.Contains(string(switched), "add element inet fw4 "+LinuxSelectorMapName(group.ID)+" { 0 : goto "+
			LinuxSelectorChainName(group.ID, 0)+" }") {
		t.Fatalf("the fw4 switch is not a single-element replacement: %s", switched)
	}
	if _, err := LinuxSelectorSwitchText(group, 5); err == nil {
		t.Fatal("an out-of-range fw4 switch rendered")
	}
	if _, err := LinuxSelectorText(group, "nat"); err == nil {
		t.Fatal("a selector fragment rendered for a table other than fw4")
	}
}

// TestLinuxSelectorReleasePublishesAndVerifies runs the complete v9 pipeline:
// two approved egress candidates are preinstalled, the initial element keeps the
// first available one, PlanHash covers the candidate set, and a node artifact
// that moves a candidate's table or the initial position is rejected.
func TestLinuxSelectorReleasePublishesAndVerifies(t *testing.T) {
	caps, inv, intent := directWireGuardCompileFixture(domain.PathIPv4)
	caps.SchemaVersion, inv.SchemaVersion = LinuxSelectorCapabilitiesSchema, LinuxSelectorInventorySchema
	caps.Nodes[0].WireGuardIntervals = true
	first := caps.Nodes[0].Egresses[0]
	second := first
	second.ID, second.LeaseID, second.State = "tunnel-backup", "egress-backup", hostEgressUnavailable
	second.Mark, second.Table = 84, 100
	second.LookupPriority, second.TerminalPriority = 1110, 1111
	second.WireGuard = &domain.LinuxWireGuardPath{Local: first.WireGuard.Local, Remote: first.WireGuard.Remote, RouteProtocol: "static"}
	caps.Nodes[0].Egresses = append(caps.Nodes[0].Egresses, second)
	backup := inv.Witnesses[0]
	backup.EgressID = second.ID
	inv.Witnesses = append(inv.Witnesses, backup)
	intent = strings.Replace(intent, `"egress":"tunnel"`, `"egress":"tunnel","alternatives":["tunnel-backup"]`, 1)

	snapshots := wireGuardSnapshots(t, caps, inv, intent)
	raw, hash, err := CompileArtifact("tenant", LinuxSelectorReleaseCompiler, snapshots)
	if err != nil {
		t.Fatal(err)
	}
	artifact, err := VerifyLinuxHostArtifact(raw, "tenant", "n1", "ns", hash)
	if err != nil {
		t.Fatalf("the v9 release was not verifiable: %v", err)
	}
	if VerifyLinuxHostNodeArtifact(artifact, "tenant", "n1", "ns", hash) != nil {
		t.Fatal("the v9 node artifact was not verifiable")
	}
	program := artifact.Plan.Program
	if len(program.Selectors) != 1 || len(program.Selectors[0].Candidates) != 2 || program.Selectors[0].Initial != 0 {
		t.Fatalf("the release did not preinstall both approved candidates: %+v", program.Selectors)
	}
	candidates := program.Selectors[0].Candidates
	if candidates[1].EgressID != second.ID || candidates[1].Table != second.Table || candidates[1].Mark != second.Mark {
		t.Fatalf("the unavailable candidate lost its dedicated table or mark: %+v", candidates[1])
	}
	if len(program.Routes) != 1 || program.Routes[0].SelectorID != program.Selectors[0].ID ||
		program.Routes[0].EgressID != first.ID {
		t.Fatal("the route does not follow the initial approved candidate")
	}
	// The unreachable candidate keeps the empty-table proof the node verifies,
	// so a switch onto it fails closed instead of using an unexamined table.
	if len(program.UnavailableEgresses) != 1 || program.UnavailableEgresses[0].EgressID != second.ID ||
		program.UnavailableEgresses[0].Table != second.Table {
		t.Fatalf("the unreachable candidate has no empty-table proof: %+v", program.UnavailableEgresses)
	}
	forward, pre, err := RenderLinuxHostRouteNFT(program)
	if err != nil {
		t.Fatal(err)
	}
	// The guard admits both candidates and the classifier enters the group.
	if !bytes.Contains(forward, []byte(`"tun0"`)) && !bytes.Contains(forward, []byte(`"`+first.Interface+`"`)) {
		t.Fatal("the forwarding guard lost the initial candidate's interface")
	}
	if !bytes.Contains(pre, []byte(`"goto"`)) || !bytes.Contains(pre, []byte(LinuxSelectorGroupName(program.Selectors[0].ID))) {
		t.Fatal("the classifier does not enter the policy group")
	}

	// The candidate set and initial position are part of the signed plan.
	moved := artifact
	moved.Plan.Program.Selectors = slices.Clone(program.Selectors)
	moved.Plan.Program.Selectors[0].Candidates[1].Table = 101
	if VerifyLinuxHostNodeArtifact(moved, "tenant", "n1", "ns", hash) == nil {
		t.Fatal("a rewritten candidate table was accepted")
	}
	shifted := artifact
	shifted.Plan.Program.Selectors = slices.Clone(program.Selectors)
	shifted.Plan.Program.Selectors[0].Candidates = slices.Clone(program.Selectors[0].Candidates)
	shifted.Plan.Program.Selectors[0].Initial = 1
	if VerifyLinuxHostNodeArtifact(shifted, "tenant", "n1", "ns", hash) == nil {
		t.Fatal("a rewritten initial position was accepted")
	}
	// A rewritten PlanHash-derived release is rejected against the authorized
	// hash.
	if _, err := VerifyLinuxHostArtifact(raw, "tenant", "n1", "ns", strings.Repeat("f", 64)); err == nil {
		t.Fatal("an unauthorized plan hash was accepted")
	}
	// The candidate set is part of PlanHash: publishing a version with a
	// different candidate order yields a different hash.
	reorderedIntent := strings.Replace(intent, `"egress":"tunnel","alternatives":["tunnel-backup"]`, `"egress":"tunnel-backup","alternatives":["tunnel"]`, 1)
	if reorderedIntent == intent {
		t.Fatal("the fixture did not rewrite the candidate order")
	}
	reordered := wireGuardSnapshots(t, caps, inv, reorderedIntent)
	reorderedRaw, other, err := CompileArtifact("tenant", LinuxSelectorReleaseCompiler, reordered)
	if err != nil {
		t.Fatalf("the reordered candidate set did not compile: %v", err)
	}
	if other == hash || bytes.Equal(reorderedRaw, raw) {
		t.Fatal("candidate order did not change the plan hash")
	}
	// The reordered version now leads with the candidate that was unavailable
	// in the first version, so its initial position follows availability.
	reorderedArtifact, err := VerifyLinuxHostArtifact(reorderedRaw, "tenant", "n1", "ns", other)
	if err != nil || reorderedArtifact.Plan.Program.Selectors[0].Initial != 1 {
		t.Fatalf("the reordered version did not keep the first available candidate: %v", err)
	}
}
