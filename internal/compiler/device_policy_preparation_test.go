package compiler

import (
	"encoding/json"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func TestDevicePolicyPreparationProjectsAuthorizedOPNsenseSourcesAndKeepsPredecessor(t *testing.T) {
	candidate := devicePolicyFixture(t, domain.InventoryOPNsenseConfigd, "opt3", "wg1", "chosen-role", "policy", testProxyDevicePolicy)
	candidate.Sources[0] = netip.MustParsePrefix("10.66.20.11/32")
	deployment, err := ComposeDevicePolicyDeployment(devicePolicyTestNode, []DevicePolicyBinding{candidate}, nil)
	if err != nil {
		t.Fatal(err)
	}
	model, policy := opnsensePolicyFixture()
	model.Scope = *deployment.Manifest().Destinations
	model.DNSResolver = &domain.OPNsenseDNSResolver{
		Scope:         domain.DNSResolverScope{Node: devicePolicyTestNode, IngressPointID: "node", ResolverID: "company-dns", Generation: 1},
		IngressDevice: "vtnet2", IdleTimeoutSeconds: 60,
	}
	template := checkedPFDeviceInputs(t, model, policy)
	selected, err := BuildDevicePolicyPreparation(deployment, template)
	if err != nil {
		t.Fatal(err)
	}
	wantRole := domain.RoleBindingResourceID(candidate.Version.Intent.Subject)
	pf := selected.OPNsense
	if pf == nil || len(pf.Model.Sources) != 1 || pf.Model.Sources[0].SubjectID != wantRole ||
		pf.Model.Sources[0].InterfaceKey != "opt3" || pf.Model.Sources[0].Device != "wg1" ||
		len(pf.Model.Egresses) != 1 || pf.Model.Egresses[0].ID != "proxy" {
		t.Fatal("projected policy did not select the exact registered client and egress")
	}
	if pf.Model.DNSResolver != nil || !reflect.DeepEqual(pf.Prior.Program.Model.DNSResolver, model.DNSResolver) {
		t.Fatal("local policy on another interface should omit the unused resolver and keep it in the signed template")
	}
	projected, err := AnalyzeIntentSnapshot("tenant", selected.Intent)
	if err != nil {
		t.Fatal(err)
	}
	program, err := CompileOPNsensePolicyProgram("tenant", projected.Resolved.Policy, pf.Model)
	if err != nil {
		t.Fatal(err)
	}
	fresh := pfDeviceProof(program)
	raw, _ := json.Marshal(fresh)
	current, err := selected.CompilationInputs(template, raw)
	if err != nil || current.Generation != 2 || !reflect.DeepEqual(current.Inventory, selected.Inventory) {
		t.Fatalf("verified capabilities were not packaged with the projected inventory: %v", err)
	}
	fresh.Preparation.ExternalModelDigest = strings.Repeat("9", 64)
	conflict, _ := json.Marshal(fresh)
	if _, err := selected.CompilationInputs(template, conflict); err == nil {
		t.Fatal("external PF configuration was silently adopted")
	}

	second := devicePolicyFixture(t, domain.InventoryOPNsenseConfigd, "lan", "vtnet2", "another-role", "domestic", testDomesticDevicePolicy)
	second.Sources[0] = netip.MustParsePrefix("10.64.20.11/32")
	// This policy uses both old egress resources in the template.
	second = replaceTestDevicePolicy(t, second, "domestic", `{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"route","egress":"direct"},"addressGroups":[],"rules":[]}`)
	both, err := ComposeDevicePolicyDeployment(devicePolicyTestNode, []DevicePolicyBinding{candidate, second}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BuildDevicePolicyPreparation(both, current); err == nil {
		t.Fatal("active subset alone invented missing source and egress capability")
	}
	extended, err := BuildDevicePolicyPreparationFromTemplate(both, current, template)
	if err != nil {
		t.Fatal(err)
	}
	if len(extended.OPNsense.Model.Sources) != 2 || len(extended.OPNsense.Model.Egresses) != 2 ||
		len(extended.OPNsense.Prior.Program.Model.Sources) != 1 || extended.BaselineDigest == extended.TemplateDigest ||
		!reflect.DeepEqual(extended.OPNsense.Model.DNSResolver, model.DNSResolver) {
		t.Fatal("expanded template overwrote the actual active predecessor")
	}
	second.NativeInterfaceKey = "opt7"
	foreign, err := ComposeDevicePolicyDeployment(devicePolicyTestNode, []DevicePolicyBinding{second}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BuildDevicePolicyPreparation(foreign, template); err == nil {
		t.Fatal("wrong PF logical interface was accepted for physical source")
	}
}

func replaceTestDevicePolicy(t *testing.T, binding DevicePolicyBinding, resource, body string) DevicePolicyBinding {
	t.Helper()
	raw := []byte(body)
	ref := &domain.RoleBindingPolicy{TenantID: "tenant", ResourceID: resource, Revision: 1, Digest: policyDigest(raw)}
	binding.Version.Intent.Policy = ref
	digest, err := binding.Version.Intent.Digest()
	if err != nil {
		t.Fatal(err)
	}
	binding.Version.Digest = digest
	binding.Policy = domain.Snapshot{Kind: domain.SnapshotIntent, Version: RoleBindingPolicySnapshotVersion(*ref), Digest: ref.Digest, Content: raw}
	return binding
}

func checkedPFDeviceInputs(t *testing.T, model domain.OPNsensePolicyModel, policy domain.Policy) domain.CompilationInputs {
	t.Helper()
	program, err := CompileOPNsensePolicyProgram("tenant", policy, model)
	if err != nil {
		t.Fatal(err)
	}
	var ingress []compileIngress
	for _, row := range model.Sources {
		ingress = append(ingress, compileIngress{TenantID: "tenant", SubjectID: row.SubjectID, NodeID: model.NodeID,
			NamespaceID: model.NamespaceID, Interface: row.Device, Sources: []netip.Prefix{row.Source}})
	}
	inventory, _ := json.Marshal(compileInventory{SchemaVersion: InventoryCompileSchema, Complete: true, Ingress: ingress})
	capabilities, _ := json.Marshal(pfDeviceProof(program))
	snap := func(kind domain.SnapshotKind, raw []byte) domain.Snapshot {
		return domain.Snapshot{Kind: kind, Version: "fixture-v1", Digest: policyDigest(raw), Content: raw}
	}
	return domain.CompilationInputs{TenantID: "tenant", ResourceID: "resource", Generation: 1,
		Inventory: snap(domain.SnapshotInventory, inventory), Capabilities: snap(domain.SnapshotCapabilities, capabilities),
		Sources: snap(domain.SnapshotSources, []byte(`{"schemaVersion":"switchyard.compile-rule-sources.v1","tenantId":"tenant","sources":[]}`))}
}

func pfDeviceProof(program domain.OPNsensePolicyProgram) OPNsensePolicyCapabilities {
	proof := domain.OPNsensePolicyPreparation{SchemaVersion: domain.OPNsensePolicyPreparationVersion, Program: program,
		OriginalRows: []string{`<rule uuid="12345678-1234-5678-9234-123456789abc"></rule>`}, CandidateGroupDigest: strings.Repeat("a", 64),
		ProtectionGroupDigest: strings.Repeat("b", 64), GroupBeforeDigest: strings.Repeat("c", 64), ExternalModelDigest: strings.Repeat("d", 64),
		NativeUnmanagedDigest: strings.Repeat("e", 64), NativeBeforeDigest: strings.Repeat("f", 64), NativeCandidateDigest: policyDigest(RenderOPNsensePolicy(program)),
		PathDigest: strings.Repeat("1", 64)}
	return OPNsensePolicyCapabilities{SchemaVersion: OPNsensePolicyCapabilitiesSchema, Preparation: proof}
}

func TestDevicePolicyPreparationOpenWrtKeepsOnlySelectedPathsForLANAndWireGuard(t *testing.T) {
	universal := `{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"route","egress":"proxy"},"addressGroups":[],"rules":[]}`
	lan := devicePolicyFixture(t, domain.InventoryOpenWrtNetifd, "lan", "eth2", "lan-role", "proxy", universal)
	wg := devicePolicyFixture(t, domain.InventoryOpenWrtNetifd, "wg", "wg0", "wg-role", "proxy", universal)
	wg.Sources[0] = netip.MustParsePrefix("10.66.20.11/32")
	deployment, err := ComposeDevicePolicyDeployment(devicePolicyTestNode, []DevicePolicyBinding{lan, wg}, nil)
	if err != nil {
		t.Fatal(err)
	}
	model := openWrtDevicePolicyFixture(deployment.Manifest().Destinations)
	model.Sources = []domain.LinuxForwardBlock{
		{SubjectID: "lan-old", Interface: "eth2", Source: lan.Sources[0]}, {SubjectID: "wg-old", Interface: "wg0", Source: wg.Sources[0]},
	}
	priorIntent := domain.Policy{Default: &domain.Action{Kind: domain.ActionRoute, Egress: "proxy"}, Rules: []domain.Rule{{
		ID: "lan-legacy", Order: 1, Match: domain.Match{Sources: lan.Sources}, Action: domain.Action{Kind: domain.ActionRoute, Egress: "direct"},
	}}}
	template := checkedWRTDeviceInputs(t, model, priorIntent)
	result, err := BuildDevicePolicyPreparation(deployment, template)
	if err != nil {
		t.Fatal(err)
	}
	wrt := result.OpenWrt
	if len(wrt.Model.Egresses) != 1 || wrt.Model.Egresses[0].ID != "proxy" || len(wrt.Candidate.Paths) != 2 ||
		len(wrt.Prior.Candidate.Paths) != 2 || wrt.Candidate.Paths[0].IngressNetwork != "lan" || wrt.Candidate.Paths[1].IngressNetwork != "wg" {
		t.Fatal("selected path projection changed source coverage or retained an unused egress")
	}
	for _, path := range wrt.Candidate.Paths {
		if path.Path.EgressNetwork != "proxy" || path.Path.Native.Egress != "tun0" {
			t.Fatal("prepared candidate included an unused native egress declaration")
		}
	}
	wrong := lan
	wrong.NativeInterfaceKey = "wrong"
	deployment, err = ComposeDevicePolicyDeployment(devicePolicyTestNode, []DevicePolicyBinding{wrong, wg}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BuildDevicePolicyPreparation(deployment, template); err == nil {
		t.Fatal("logical mismatch with an actual native return declaration was accepted")
	}
}

func checkedWRTDeviceInputs(t *testing.T, model OpenWrtPolicyModel, policy domain.Policy) domain.CompilationInputs {
	t.Helper()
	program, err := CompileOpenWrtPolicyProgram("tenant", policy, model)
	if err != nil {
		t.Fatal(err)
	}
	var paths []domain.OpenWrtPolicyRouteLease
	for _, route := range program.Routing.Routes {
		incoming := "lan"
		if route.Ingress == "wg0" {
			incoming = "wg"
		}
		paths = append(paths, domain.OpenWrtPolicyRouteLease{IngressNetwork: incoming, Path: domain.OpenWrtNativeRouteLease{
			Forward: model.Lease, EgressNetwork: route.EgressID,
			IPv4:  &domain.OpenWrtPathSections{Lookup: "lookup-" + route.EgressID, Terminal: "terminal-" + route.EgressID, Route: "route-" + route.EgressID},
			Reply: &domain.OpenWrtReplyPrefixes{IPv4: netip.PrefixFrom(route.Source, 24).Masked()},
			Native: domain.NativeRouteLease{Device: 4, Inode: 4026531840, Ingress: route.Ingress, Egress: route.Egress,
				Mark: route.Mark, Mask: route.Mask, Table: route.Table, LookupPriority: route.LookupPriority, TerminalPriority: route.TerminalPriority,
				Packets: []domain.NativeRoutePacket{{Source: route.Source, Destination: route.Destination, Gateway: route.Gateway,
					DestinationLast: domain.NativeDestinationBound{Addr: route.DestinationLast}}}},
		}})
	}
	definitions := []byte("chain swy_roles {}\nchain swy_roles_cls {}\n")
	fragment, err := RenderOpenWrtPolicy(program)
	if err != nil {
		t.Fatal(err)
	}
	proof := domain.OpenWrtPolicyPreparation{SchemaVersion: "switchyard.openwrt-policy-preparation.v2", OriginalDefinitions: definitions,
		PriorForwardDigest: strings.Repeat("c", 64), PriorClassifierDigest: strings.Repeat("d", 64), ClassifierDigest: model.ClassifierBaseDigest,
		ClassifierJumpDigest: strings.Repeat("e", 64), RoutingDigest: strings.Repeat("f", 64),
		CandidateDefinitionsDigest: policyDigest(fragment), CandidateFW4Digest: strings.Repeat("1", 64),
		Expected: domain.OpenWrtForwardBlockPrior{L3Device: "eth2", NetworkDigest: strings.Repeat("2", 64), FirewallDigest: strings.Repeat("3", 64),
			DefinitionsDigest: policyDigest(definitions), JumpDigest: strings.Repeat("4", 64), ActiveChainDigest: model.ForwardingBaseDigest},
		Candidate: domain.OpenWrtPolicyCandidate{NamespaceDevice: 4, NamespaceInode: 4026531840, Program: program, Paths: paths},
	}
	var ingress []compileIngress
	for _, row := range model.Sources {
		ingress = append(ingress, compileIngress{TenantID: "tenant", SubjectID: row.SubjectID, NodeID: model.NodeID,
			NamespaceID: model.NamespaceID, Interface: row.Interface, Sources: []netip.Prefix{row.Source}})
	}
	inventory, _ := json.Marshal(compileInventory{SchemaVersion: InventoryCompileSchema, Complete: true, Ingress: ingress})
	capabilities, _ := json.Marshal(OpenWrtPolicyCapabilities{SchemaVersion: OpenWrtPolicyCapabilitiesSchema, Model: model, Preparation: proof})
	snap := func(kind domain.SnapshotKind, raw []byte) domain.Snapshot {
		return domain.Snapshot{Kind: kind, Version: "fixture-v1", Digest: policyDigest(raw), Content: raw}
	}
	return domain.CompilationInputs{TenantID: "tenant", ResourceID: "resource", Generation: 1,
		Inventory: snap(domain.SnapshotInventory, inventory), Capabilities: snap(domain.SnapshotCapabilities, capabilities),
		Sources: snap(domain.SnapshotSources, []byte(`{"schemaVersion":"switchyard.compile-rule-sources.v1","tenantId":"tenant","sources":[]}`))}
}
