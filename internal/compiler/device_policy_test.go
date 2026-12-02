package compiler

import (
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

var devicePolicyTestNode = domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "node", NamespaceID: "root"}

const testDomesticDevicePolicy = `{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"block"},"addressGroups":[],"rules":[{"id":"deny","order":1,"match":{"destinations":["203.0.113.9/32"]},"action":{"kind":"block"}},{"id":"direct","order":2,"match":{"sources":["10.64.10.11/32"],"destinations":["203.0.113.0/24"]},"action":{"kind":"route","egress":"direct"}}]}`
const testProxyDevicePolicy = `{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"route","egress":"proxy"},"addressGroups":[],"rules":[]}`

func TestLinuxDevicePolicyKeepsOtherRolesAndUsesAuthorizedFallback(t *testing.T) {
	kind := domain.InventoryLinuxNetlink
	first := devicePolicyFixture(t, kind, "lan", "eth2", "same-device", "domestic", testDomesticDevicePolicy)
	second := devicePolicyFixture(t, kind, "wg", "wg0", "same-device", "global", testProxyDevicePolicy)
	nextBody := strings.Replace(testProxyDevicePolicy, `"egress":"proxy"`, `"egress":"direct","alternatives":["proxy"]`, 1)
	next := devicePolicyFixture(t, kind, "lan", "eth2", "same-device", "new-policy", nextBody)
	next.Version.Revision = 2
	base := []DevicePolicyBinding{first, second}
	compiled := func(current []DevicePolicyBinding, change *DevicePolicyBinding, model LinuxDevicePolicyModel) domain.LinuxRoutedProgram {
		t.Helper()
		deployment, err := ComposeDevicePolicyDeployment(devicePolicyTestNode, current, change)
		if err != nil {
			t.Fatal(err)
		}
		model.Destinations = *deployment.Manifest().Destinations
		program, err := CompileLinuxDevicePolicyProgram(deployment, model)
		if err != nil {
			t.Fatal(err)
		}
		return program
	}
	model := LinuxDevicePolicyModel{Scope: devicePolicyTestNode, NFTVersion: "1.1.7",
		Prerouting: domain.LinuxRouteChain{Table: "owned", Chain: "classify", LeaseID: "classify", BaseDigest: strings.Repeat("a", 64)},
		Forwarding: domain.LinuxRouteChain{Table: "owned", Chain: "guard", LeaseID: "guard", BaseDigest: strings.Repeat("b", 64)},
		Sources: []domain.LinuxForwardBlock{
			{SubjectID: "observed-lan", Interface: first.NativeDevice, Source: first.Sources[0]},
			{SubjectID: "observed-wg", Interface: second.NativeDevice, Source: second.Sources[0]},
		},
		Egresses: []LinuxDevicePolicyEgress{
			{ID: "direct", LeaseID: "direct", Interface: "eth1", Family: domain.PathIPv4, Gateway: netip.MustParseAddr("198.51.100.1"),
				Slot: domain.LinuxMeshSlot{Mark: 1, Mask: 255, Table: 10001, LookupPriority: 80, TerminalPriority: 81}, MaxPacketBytes: 1380},
			{ID: "proxy", LeaseID: "proxy", Interface: "tun0", Family: domain.PathIPv4, Gateway: netip.MustParseAddr("172.19.0.2"),
				Slot: domain.LinuxMeshSlot{Mark: 2, Mask: 255, Table: 10002, LookupPriority: 82, TerminalPriority: 83}, MaxPacketBytes: 1380},
		},
	}
	before := compiled(base, nil, model)
	packets := []struct{ iface, addr, want string }{
		{"eth2", "203.0.113.8", "eth1"},
		{"eth2", "203.0.113.9", ""},
		{"wg0", "203.0.113.9", "tun0"},
	}
	for _, p := range packets {
		assertDeviceRoute(t, domain.OpenWrtPolicyProgram{Routing: before}, p.iface, netip.MustParseAddr(p.addr), p.want)
	}
	model.Egresses[0].Unavailable = true
	after := compiled(base, &next, model)
	assertDeviceRoute(t, domain.OpenWrtPolicyProgram{Routing: after}, "eth2", netip.MustParseAddr("203.0.113.9"), "tun0")
	if len(after.UnavailableEgresses) != 1 || after.UnavailableEgresses[0].EgressID != "direct" {
		t.Fatal("the fallback did not bind the primary's native unavailability")
	}
	if !reflect.DeepEqual(deviceRoutes(domain.OpenWrtPolicyProgram{Routing: before}, "wg0"), deviceRoutes(domain.OpenWrtPolicyProgram{Routing: after}, "wg0")) {
		t.Fatal("rebinding a LAN device changed a WireGuard device's native rules")
	}
	unbind := devicePolicyUnbind(t, next.Version)
	after = compiled([]DevicePolicyBinding{next, second}, &unbind, model)
	if len(after.ManagedSources) != 1 || after.ManagedSources[0].Interface != "wg0" ||
		!reflect.DeepEqual(deviceRoutes(domain.OpenWrtPolicyProgram{Routing: before}, "wg0"), deviceRoutes(domain.OpenWrtPolicyProgram{Routing: after}, "wg0")) {
		t.Fatal("unbinding a LAN device changed the remaining WireGuard rules")
	}
}

func TestDevicePolicyOpenWrtKeepsOtherRolesWhenReboundAndUnbound(t *testing.T) {
	first := devicePolicyFixture(t, domain.InventoryOpenWrtNetifd, "lan", "eth2", "same-device", "domestic", testDomesticDevicePolicy)
	second := devicePolicyFixture(t, domain.InventoryOpenWrtNetifd, "wg", "wg0", "same-device", "global", testProxyDevicePolicy)
	before := []DevicePolicyBinding{first, second}
	deployment, err := ComposeDevicePolicyDeployment(devicePolicyTestNode, before, nil)
	if err != nil {
		t.Fatal(err)
	}
	reversed, err := ComposeDevicePolicyDeployment(devicePolicyTestNode, []DevicePolicyBinding{second, first}, nil)
	if err != nil || deployment.Digest() != reversed.Digest() {
		t.Fatalf("input order changed deployment identity: %v", err)
	}
	model := openWrtDevicePolicyFixture(deployment.Manifest().Destinations)
	program, err := CompileOpenWrtDevicePolicyProgram(deployment, model)
	if err != nil {
		t.Fatal(err)
	}
	if len(program.Routing.ManagedSources) != 2 || program.Routing.ManagedSources[0].SubjectID == program.Routing.ManagedSources[1].SubjectID {
		t.Fatal("same local role and IP on distinct attachments were merged")
	}
	allowed, denied := netip.MustParseAddr("203.0.113.8"), netip.MustParseAddr("203.0.113.9")
	assertDeviceRoute(t, program, "eth2", allowed, "eth1")
	assertDeviceRoute(t, program, "eth2", denied, "")
	assertDeviceRoute(t, program, "wg0", denied, "tun0")

	replace := devicePolicyFixture(t, domain.InventoryOpenWrtNetifd, "lan", "eth2", "same-device", "global", testProxyDevicePolicy)
	replace.Version.Revision = 2
	rebound, err := ComposeDevicePolicyDeployment(devicePolicyTestNode, before, &replace)
	if err != nil {
		t.Fatal(err)
	}
	programAfter, err := CompileOpenWrtDevicePolicyProgram(rebound, model)
	if err != nil {
		t.Fatal(err)
	}
	assertDeviceRoute(t, programAfter, "eth2", denied, "tun0")
	if !reflect.DeepEqual(deviceRoutes(program, "wg0"), deviceRoutes(programAfter, "wg0")) {
		t.Fatal("rebinding one device changed another device's routes")
	}
	if _, err := ComposeDevicePolicyDeployment(devicePolicyTestNode, []DevicePolicyBinding{replace, second}, &replace); !errors.Is(err, domain.ErrRoleBindingRevision) {
		t.Fatalf("stale successor accepted: %v", err)
	}

	unbound := devicePolicyUnbind(t, replace.Version)
	current := []DevicePolicyBinding{replace, second}
	current[0].Policy.Content = nil // Removing ownership does not require rereading the removed policy.
	deployment, err = ComposeDevicePolicyDeployment(devicePolicyTestNode, current, &unbound)
	if err != nil {
		t.Fatal(err)
	}
	programAfter, err = CompileOpenWrtDevicePolicyProgram(deployment, model)
	if err != nil {
		t.Fatal(err)
	}
	if len(programAfter.Routing.ManagedSources) != 1 || programAfter.Routing.ManagedSources[0].Interface != "wg0" ||
		!reflect.DeepEqual(deviceRoutes(program, "wg0"), deviceRoutes(programAfter, "wg0")) {
		t.Fatal("unbind failed to preserve the remaining device")
	}
	last := devicePolicyUnbind(t, second.Version)
	empty, err := ComposeDevicePolicyDeployment(devicePolicyTestNode, []DevicePolicyBinding{unbound, second}, &last)
	if err != nil || len(empty.Manifest().Roles) != 0 {
		t.Fatalf("last unbind did not leave empty desired state: %v", err)
	}
	if _, err := CompileOpenWrtDevicePolicyProgram(empty, model); !errors.Is(err, ErrDevicePolicyRemovalRequired) {
		t.Fatalf("empty desired state must use owned native removal: %v", err)
	}
}

func TestDevicePolicyOPNsenseScopesPolicyToInterfaceAndPreservesReferences(t *testing.T) {
	first := devicePolicyFixture(t, domain.InventoryOPNsenseConfigd, "lan", "vtnet2", "same-device", "domestic", testDomesticDevicePolicy)
	second := devicePolicyFixture(t, domain.InventoryOPNsenseConfigd, "opt3", "wg1", "same-device", "global", testProxyDevicePolicy)
	first.ObjectLibraries = []domain.ObjectLibraryReference{{TenantID: "tenant", LibraryID: "library", Revision: 3, Digest: strings.Repeat("b", 64)}}
	second.EgressTargets = []domain.EgressTargetReference{{TenantID: "tenant", EgressID: "proxy", Revision: 7, Digest: strings.Repeat("a", 64)}}
	deployment, err := ComposeDevicePolicyDeployment(devicePolicyTestNode, []DevicePolicyBinding{second, first}, nil)
	if err != nil {
		t.Fatal(err)
	}
	manifest := deployment.Manifest()
	if !reflect.DeepEqual(manifest.Roles[0].ObjectLibraries, first.ObjectLibraries) || !reflect.DeepEqual(manifest.Roles[1].EgressTargets, second.EgressTargets) || manifest.Roles[0].Policy.Digest != first.Policy.Digest {
		t.Fatal("immutable provenance was lost")
	}
	digest := deployment.Digest()
	manifest.Roles[1].EgressTargets[0].Revision++
	manifest.Roles[0].Version.Intent.Management.InternetDestinations[0] = netip.MustParsePrefix("0.0.0.0/0")
	manifest.Roles[0].Sources[0] = netip.MustParsePrefix("10.64.10.1/32")
	if deployment.Digest() != digest {
		t.Fatal("mutable manifest changed the frozen deployment")
	}
	model, _ := opnsensePolicyFixture()
	model.Sources, model.Scope = nil, *deployment.Manifest().Destinations
	program, err := CompileOPNsenseDevicePolicyProgram(deployment, model)
	if err != nil {
		t.Fatal(err)
	}
	want := []struct {
		device, key, ip, exit string
		action                domain.ActionKind
	}{
		{"vtnet2", "lan", "203.0.113.8", "direct", domain.ActionRoute},
		{"vtnet2", "lan", "203.0.113.9", "", domain.ActionBlock},
		{"wg1", "opt3", "203.0.113.9", "proxy", domain.ActionRoute},
	}
	for _, packet := range want {
		matched := []domain.OPNsensePolicyRule{}
		for _, r := range program.Rules {
			if r.Device == packet.device && r.InterfaceKey == packet.key && slices.ContainsFunc(r.Destinations, func(p netip.Prefix) bool {
				return p.Contains(netip.MustParseAddr(packet.ip))
			}) {
				matched = append(matched, r)
			}
		}
		if len(matched) != 1 || matched[0].EgressID != packet.exit || matched[0].Action != packet.action {
			t.Fatalf("PF matched %+v for %+v", matched, packet)
		}
	}

	first.EgressTargets = slices.Clone(second.EgressTargets)
	first.EgressTargets[0].Revision--
	conflicted, err := ComposeDevicePolicyDeployment(devicePolicyTestNode, []DevicePolicyBinding{first, second}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CompileOPNsenseDevicePolicyProgram(conflicted, model); err == nil {
		t.Fatal("PF v2 accepted one native egress ID for conflicting target versions")
	}
}

func TestDevicePolicyRejectsAmbiguousClassifiersAndStalePolicy(t *testing.T) {
	first := devicePolicyFixture(t, domain.InventoryOpenWrtNetifd, "lan", "eth2", "first", "domestic", testDomesticDevicePolicy)
	second := devicePolicyFixture(t, domain.InventoryOpenWrtNetifd, "guest", "eth2", "second", "global", testProxyDevicePolicy)
	if _, err := ComposeDevicePolicyDeployment(devicePolicyTestNode, []DevicePolicyBinding{first, second}, nil); err == nil {
		t.Fatal("same host address on one physical interface was assigned conflicting owners")
	}
	if _, err := ComposeDevicePolicyDeployment(devicePolicyTestNode, []DevicePolicyBinding{first, first}, nil); err == nil {
		t.Fatal("two revisions of one role accepted for one node deployment")
	}
	second.NativeDevice = "eth3"
	second.Policy.Content = []byte(testDomesticDevicePolicy)
	if _, err := ComposeDevicePolicyDeployment(devicePolicyTestNode, []DevicePolicyBinding{first, second}, nil); err == nil {
		t.Fatal("mutable policy bytes passed an immutable policy reference")
	}
	second = devicePolicyFixture(t, domain.InventoryOpenWrtNetifd, "guest", "eth3", "second", "global", testProxyDevicePolicy)
	second.Version.Intent.Management.InternalDestinations = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	second.Version.Digest, _ = second.Version.Intent.Digest()
	if _, err := ComposeDevicePolicyDeployment(devicePolicyTestNode, []DevicePolicyBinding{first, second}, nil); err == nil {
		t.Fatal("incompatible native destination ownership was widened")
	}
}

func devicePolicyFixture(t *testing.T, platform domain.InventorySourceKind, ingress, device, subject, resource, body string) DevicePolicyBinding {
	t.Helper()
	tenant, node := devicePolicyTestNode.TenantID, devicePolicyTestNode.NodeID
	policy := domain.RoleBindingPolicy{TenantID: tenant, ResourceID: resource, Revision: 1, Digest: policyDigest([]byte(body))}
	intent := domain.RoleBindingIntent{
		SchemaVersion: domain.RoleBindingIntentVersion, Managed: true,
		Subject: domain.RoleBindingSubject{TenantID: tenant, NodeID: node, IngressPointID: ingress, SubjectID: subject},
		Policy:  &policy,
		Management: &domain.RoleBindingManagement{
			Interface: domain.InventoryInterfaceReference{
				Scope:       domain.InventoryObservationScope{NodeRecoveryScope: devicePolicyTestNode, IngressPointID: ingress},
				Source:      domain.InventorySource{Kind: platform, NativeKey: ingress},
				InterfaceID: device,
			},
			ConfirmationRevision: 1, Visibility: domain.SubjectIndividual,
			InternetDestinations:   []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
			InternalDestinations:   []netip.Prefix{},
			ManagementDestinations: []netip.Prefix{},
		},
	}
	digest, err := intent.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return DevicePolicyBinding{
		Version:      domain.RoleBindingVersion{Revision: 1, Digest: digest, Intent: intent},
		NativeDevice: device, NativeInterfaceKey: ingress, Sources: []netip.Prefix{netip.MustParsePrefix("10.64.10.11/32")},
		Policy: domain.Snapshot{Kind: domain.SnapshotIntent, Version: RoleBindingPolicySnapshotVersion(policy), Digest: policy.Digest, Content: []byte(body)},
	}
}

func devicePolicyUnbind(t *testing.T, version domain.RoleBindingVersion) DevicePolicyBinding {
	t.Helper()
	intent := domain.RoleBindingIntent{SchemaVersion: domain.RoleBindingIntentVersion, Subject: version.Intent.Subject}
	digest, err := intent.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return DevicePolicyBinding{Version: domain.RoleBindingVersion{Revision: version.Revision + 1, Digest: digest, Intent: intent}}
}

func openWrtDevicePolicyFixture(scope *domain.LinuxBlockScope) OpenWrtPolicyModel {
	return OpenWrtPolicyModel{
		NodeID: "node", NamespaceID: "root", OwnerTenant: "tenant",
		Distribution: "ImmortalWrt", SystemVersion: "24.10.4", Target: "x86/64", NFTVersion: "1.1.1",
		Lease: domain.OpenWrtForwardLease{LeaseID: "roles", NetworkInterface: "lan"}, Scope: scope,
		ForwardingBaseDigest: strings.Repeat("a", 64), ClassifierBaseDigest: strings.Repeat("b", 64),
		Egresses: []OpenWrtPolicyEgress{
			{ID: "direct", LeaseID: "direct", Interface: "eth1", Gateway: netip.MustParseAddr("198.51.100.1"), Mark: 0x10000, Mask: 0xff0000, Table: 10001, LookupPriority: 80, TerminalPriority: 81, MaxPacketBytes: 1380},
			{ID: "proxy", LeaseID: "proxy", Interface: "tun0", Gateway: netip.MustParseAddr("172.19.0.2"), Mark: 0x20000, Mask: 0xff0000, Table: 10002, LookupPriority: 82, TerminalPriority: 83, MaxPacketBytes: 1380},
		},
	}
}

func deviceRoutes(program domain.OpenWrtPolicyProgram, device string) []domain.LinuxRouteSelection {
	var routes []domain.LinuxRouteSelection
	for _, route := range program.Routing.Routes {
		if route.Ingress == device {
			routes = append(routes, route)
		}
	}
	return routes
}

func assertDeviceRoute(t *testing.T, program domain.OpenWrtPolicyProgram, ingress string, destination netip.Addr, want string) {
	t.Helper()
	var egresses []string
	for _, route := range deviceRoutes(program, ingress) {
		if destination.Compare(route.Destination) >= 0 && destination.Compare(route.LastDestination()) <= 0 {
			egresses = append(egresses, route.Egress)
		}
	}
	if want == "" && len(egresses) == 0 || len(egresses) == 1 && egresses[0] == want {
		return
	}
	t.Fatalf("ingress %s destination %s routed to %v, expected %q", ingress, destination, egresses, want)
}

func TestDevicePolicyProjectionPreservesPolicyBehaviorAndPinnedInput(t *testing.T) {
	body := `{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"block"},"addressGroups":[{"id":"hosts","tenantId":"tenant","members":[{"id":"a","prefix":"10.64.10.11/32"}]}],"rules":[{"id":"route","order":-3,"match":{"sourceGroups":[{"tenantId":"tenant","groupId":"hosts"}],"destinations":["203.0.113.0/24"],"protocols":[6],"destinationPorts":[{"first":443,"last":443}]},"action":{"kind":"route","egress":"direct","alternatives":["proxy"]}},{"id":"other","order":7,"match":{"sources":["10.64.10.12/32"],"negateSources":true,"destinations":["203.0.113.8/32"]},"action":{"kind":"route","egress":"proxy"}}]}`
	first := devicePolicyFixture(t, domain.InventoryOpenWrtNetifd, "lan", "eth2", "first", "domestic", body)
	first.Sources = append(first.Sources, netip.MustParsePrefix("10.64.10.12/32"))
	second := devicePolicyFixture(t, domain.InventoryOpenWrtNetifd, "wg", "wg0", "second", "global", testProxyDevicePolicy)
	second.Sources[0] = netip.MustParsePrefix("10.64.10.13/32")
	current := []DevicePolicyBinding{first, second}
	deployment, err := ComposeDevicePolicyDeployment(devicePolicyTestNode, current, nil)
	if err != nil {
		t.Fatal(err)
	}
	projected, err := ProjectDevicePolicyIntent(deployment)
	if err != nil {
		t.Fatal(err)
	}
	compiled, err := AnalyzeIntentSnapshot("tenant", projected)
	if err != nil {
		t.Fatal(err)
	}
	tcp, udp := uint8(6), uint8(17)
	https, dns := uint16(443), uint16(53)
	for _, src := range []string{"10.64.10.11", "10.64.10.12", "10.64.10.13", "10.64.10.14"} {
		for _, dst := range []string{"203.0.113.8", "203.0.113.9", "198.51.100.6"} {
			for _, transport := range []struct {
				protocol *uint8
				port     *uint16
			}{{&tcp, &https}, {&tcp, &dns}, {&udp, &dns}} {
				for _, direct := range []bool{true, false} {
					availability := map[string]bool{"direct": direct, "proxy": true}
					flow := domain.Flow{Source: netip.MustParseAddr(src), Destination: netip.MustParseAddr(dst), Protocol: transport.protocol, DestinationPort: transport.port}
					policy := domain.Policy{Default: &domain.Action{Kind: domain.ActionBlock}}
					for _, role := range deployment.Manifest().Roles {
						if containsIP(role.Sources, flow.Source) {
							policy = deployment.policies[domain.RoleBindingResourceID(role.Version.Intent.Subject)]
							break
						}
					}
					want, expectedErr := EvaluatePolicy(policy, flow, availability)
					got, err := EvaluatePolicy(compiled.Resolved.Policy, flow, availability)
					if expectedErr != nil || err != nil || got.Action != want.Action || got.Egress != want.Egress || got.Reason != want.Reason || !slices.Equal(got.Tried, want.Tried) {
						t.Fatalf("projection changed flow %+v: got %+v (%v), want %+v (%v)", flow, got, err, want, expectedErr)
					}
				}
			}
		}
	}

	current[1].ObjectLibraries = []domain.ObjectLibraryReference{{TenantID: "tenant", LibraryID: "objects", Revision: 2, Digest: strings.Repeat("a", 64)}}
	pinned, err := ComposeDevicePolicyDeployment(devicePolicyTestNode, current, nil)
	if err != nil {
		t.Fatal(err)
	}
	next, err := ProjectDevicePolicyIntent(pinned)
	if err != nil {
		t.Fatal(err)
	}
	if projected.Digest != next.Digest || projected.Version == next.Version {
		t.Fatal("the v2 snapshot version did not bind a semantically equivalent pinned input change")
	}

	current[1].Sources = []netip.Prefix{netip.MustParsePrefix("10.64.10.11/32")}
	overlap, err := ComposeDevicePolicyDeployment(devicePolicyTestNode, current, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ProjectDevicePolicyIntent(overlap); err == nil {
		t.Fatal("legacy projection could not distinguish repeated IPs on separate interfaces")
	}

	current = []DevicePolicyBinding{first}
	current[0].Sources = append(current[0].Sources, netip.MustParsePrefix("2001:db8::11/128"))
	ambiguous, err := ComposeDevicePolicyDeployment(devicePolicyTestNode, current, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ProjectDevicePolicyIntent(ambiguous); err == nil {
		t.Fatal("legacy projection treated a negated unmatched IP family as eligible")
	}
}
