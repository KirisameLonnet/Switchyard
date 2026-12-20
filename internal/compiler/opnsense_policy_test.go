package compiler

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func TestOPNsensePolicyPreservesAllProtocolsScopeAndDistinctClients(t *testing.T) {
	model, policy := opnsensePolicyFixture()
	addr := netip.MustParseAddr
	program, err := CompileOPNsensePolicyProgram("tenant", policy, model)
	if err != nil {
		t.Fatal(err)
	}
	if len(program.Rules) != 3 {
		t.Fatalf("address sets were duplicated into %d automation rows", len(program.Rules))
	}
	selected := func(source, destination string, protocol uint8) (domain.ActionKind, string, int) {
		var action domain.ActionKind
		var egress string
		count := 0
		src, dst := addr(source), addr(destination)
		for _, r := range program.Rules {
			if !r.Source.Contains(src) || r.Protocol != nil && *r.Protocol != protocol {
				continue
			}
			for _, p := range r.Destinations {
				if p.Contains(dst) {
					action, egress = r.Action, r.EgressID
					count++
				}
			}
		}
		return action, egress, count
	}
	for i := 0; i < 256; i++ {
		for _, destination := range []string{"203.0.113.10", "203.0.113.20", "8.8.8.8"} {
			kind, egress, count := selected("10.66.20.11", destination, uint8(i))
			if kind != domain.ActionRoute || egress != "proxy" || count != 1 {
				t.Fatalf("protocol %d global route changed", i)
			}
		}
		kind, egress, count := selected("10.64.20.11", "203.0.113.10", uint8(i))
		if kind != domain.ActionRoute || egress != "direct" || count != 1 {
			t.Fatal("domestic route missing")
		}
		kind, _, count = selected("10.64.20.11", "203.0.113.20", uint8(i))
		if kind != domain.ActionBlock || count != 1 {
			t.Fatal("domestic-only client leaked")
		}
	}
	for _, destination := range []string{"10.64.10.1", "127.0.0.1", "224.0.0.1", "198.51.100.2"} {
		if _, _, n := selected("10.66.20.11", destination, 6); n != 0 {
			t.Fatal("managed policy captured an excluded native scope", destination)
		}
	}
	repeated, err := CompileOPNsensePolicyProgram("tenant", policy, model)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(program)
	b, _ := json.Marshal(repeated)
	if string(a) != string(b) {
		t.Fatal("native policy compilation is not deterministic")
	}
}

func TestOPNsenseExactTCPRoutePrecedesDefaultBlock(t *testing.T) {
	model, policy := opnsensePolicyFixture()
	policy.Rules = policy.Rules[:1]
	policy.Rules[0].Match.Protocols = []uint8{6}
	policy.Rules[0].Match.DestinationPorts = []domain.PortRange{{First: 443, Last: 443}}
	program, err := CompileOPNsensePolicyProgram("tenant", policy, model)
	if err != nil {
		t.Fatal(err)
	}
	if len(program.Rules) != 3 || program.Rules[0].Action != domain.ActionRoute {
		t.Fatalf("expected one exact pass followed by one fallback per device, got %d rules", len(program.Rules))
	}
	find := func(source, destination string, protocol uint8, port uint16) domain.ActionKind {
		for _, rule := range program.Rules {
			if !rule.Source.Contains(netip.MustParseAddr(source)) || rule.Protocol != nil && *rule.Protocol != protocol ||
				rule.Ports != nil && (port < rule.Ports.First || port > rule.Ports.Last) {
				continue
			}
			for _, prefix := range rule.Destinations {
				if prefix.Contains(netip.MustParseAddr(destination)) {
					return rule.Action
				}
			}
		}
		return ""
	}
	if find("10.64.20.11", "203.0.113.10", 6, 443) != domain.ActionRoute ||
		find("10.64.20.11", "203.0.113.10", 6, 80) != domain.ActionBlock ||
		find("10.64.20.11", "203.0.113.10", 17, 443) != domain.ActionBlock ||
		find("10.64.20.11", "203.0.113.10", 0, 0) != domain.ActionBlock ||
		find("10.66.20.11", "203.0.113.10", 6, 443) != domain.ActionBlock ||
		find("10.64.20.11", "10.64.20.1", 6, 443) != "" {
		t.Fatal("the catch-all changed an exact match or captured excluded traffic")
	}
}

func TestOPNsenseProjectedDeviceDefaultDoesNotEmitImpossibleProtocols(t *testing.T) {
	model, policy := opnsensePolicyFixture()
	source := model.Sources[0]
	policy.Rules = policy.Rules[:1]
	policy.Rules[0].Match.Protocols = []uint8{6}
	policy.Rules[0].Match.DestinationPorts = []domain.PortRange{{First: 443, Last: 443}}
	policy.Rules = append(policy.Rules, domain.Rule{ID: "projected-device-default", Order: 2, Match: domain.Match{Sources: []netip.Prefix{source.Source}},
		Action: domain.Action{Kind: domain.ActionBlock}})
	program, err := CompileOPNsensePolicyProgram("tenant", policy, model)
	if err != nil {
		t.Fatal(err)
	}
	if len(program.Rules) != 3 || program.Rules[0].Action != domain.ActionRoute ||
		program.Rules[len(program.Rules)-1].RuleID != "projected-device-default" ||
		program.Rules[len(program.Rules)-1].Protocol != nil {
		t.Fatalf("expected one exact TCP pass and broad source-specific fallback blocks, got %d rules", len(program.Rules))
	}
}

func TestOPNsenseMeshProbeRetainsInstalledSourcesAndRules(t *testing.T) {
	model, policy := opnsensePolicyFixture()
	source, exit := model.Sources[1], model.Egresses[1]
	model.Sources, model.Egresses = model.Sources[:1], model.Egresses[:1]
	policy.Rules = policy.Rules[:1]
	prior, err := CompileOPNsensePolicyProgram(model.TenantID, policy, model)
	if err != nil {
		t.Fatal(err)
	}
	probe := domain.OPNsenseMeshProbe{Source: source, ExitKey: exit.Gateway.InterfaceKey,
		ExitDevice: exit.Gateway.Device, Gateway: exit.Gateway.NextHop,
		Destination: netip.MustParseAddr("203.0.113.90"), Protocol: 6, Port: 80}
	program, err := OPNsenseMeshProbeProgram(prior, probe, exit)
	if err != nil {
		t.Fatal(err)
	}
	if len(program.Model.Sources) != 2 || len(program.Model.Egresses) != 2 ||
		!reflect.DeepEqual(program.Rules[:len(prior.Rules)], prior.Rules) ||
		program.Model.Lease != prior.Model.Lease || !reflect.DeepEqual(program.Model.Scope, prior.Model.Scope) {
		t.Fatalf("native preflight changed the prior program: %+v", program)
	}
	if _, err := OPNsenseMeshProbeProgram(program, probe, exit); err == nil {
		t.Fatal("a second preflight could overlap an existing managed source")
	}
}

func TestInitialOPNsenseMeshBindsNeutralTemplateAndOneExactDevice(t *testing.T) {
	model, policy := opnsensePolicyFixture()
	policy.Rules = nil
	blank, err := CompileOPNsensePolicyProgram(model.TenantID, policy, model)
	if err != nil {
		t.Fatal(err)
	}
	rows := []string{`<rule uuid="12345678-1234-5678-9234-123456789abc"><description>switchyard:clients:lease</description><sequence>10000</sequence><enabled>0</enabled><action>block</action><quick>1</quick><interface>lan</interface><interfacenot>0</interfacenot><direction>in</direction><ipprotocol>inet</ipprotocol><protocol>any</protocol><source_net>10.64.20.11/32</source_net><source_not>0</source_not><destination_net>any</destination_net><destination_not>0</destination_not><statetype>none</statetype></rule>`}
	digest := strings.Repeat("a", 64)
	sealed := domain.OPNsensePolicyPreparation{SchemaVersion: domain.OPNsensePolicyPreparationVersion, Program: blank,
		OriginalRows: rows, GroupBeforeDigest: opnsensePolicyGroupDigest(rows), CandidateGroupDigest: digest, ProtectionGroupDigest: digest,
		ExternalModelDigest: digest, NativeUnmanagedDigest: digest, NativeBeforeDigest: digest,
		NativeCandidateDigest: policyDigest(RenderOPNsensePolicy(blank)), PathDigest: digest}
	template, err := json.Marshal(OPNsensePolicyCapabilities{SchemaVersion: OPNsensePolicyCapabilitiesSchema, Preparation: sealed})
	if err != nil {
		t.Fatal(err)
	}
	scope := domain.NodeRecoveryScope{TenantID: model.TenantID, NodeID: model.NodeID, NamespaceID: model.NamespaceID}
	source, exit := model.Sources[0], model.Egresses[1]
	source.SubjectID = "browser-device"
	probe := domain.OPNsenseMeshProbe{Source: source, ExitKey: exit.Gateway.InterfaceKey, ExitDevice: exit.Gateway.Device,
		Gateway: exit.Gateway.NextHop, Destination: netip.MustParseAddr("203.0.113.10"), Protocol: 6, Port: 80}
	input := domain.OPNsenseMeshPreparation{PolicyResourceID: "policy", Probe: &probe}
	candidate, err := OPNsenseMeshPreparationCandidate(scope, input)
	if err != nil {
		t.Fatal(err)
	}
	job := domain.PolicyPreparationJob{Scope: scope, OPNsenseMesh: &input, Candidate: candidate,
		Baseline: domain.CompilationInputs{Capabilities: domain.Snapshot{Content: template}}}
	_, program, err := ProjectInitialOPNsenseMesh(job)
	if err != nil || !reflect.DeepEqual(program.Model.Sources, []domain.OPNsensePolicySource{source}) ||
		!reflect.DeepEqual(program.Model.Egresses, []domain.OPNsensePolicyEgress{exit}) ||
		len(program.Rules) != 2 || !probe.MatchesRule(program.Rules[0]) {
		t.Fatalf("unexpected prepared policy at revision zero: %+v %v", program, err)
	}
	result := sealed
	result.Program = program
	result.NativeCandidateDigest = policyDigest(RenderOPNsensePolicy(program))
	raw, _ := json.Marshal(OPNsensePolicyCapabilities{SchemaVersion: OPNsensePolicyCapabilitiesSchema,
		Preparation: result, EnrolledExecutionVerified: true})
	if !ValidateOPNsenseMeshPreparation(job, raw) {
		t.Fatal("the prepared policy did not validate against its sealed target")
	}
	t.Run("first native preparation for a published policy", func(t *testing.T) {
		published := input
		published.PolicyRevision = 7
		newCandidate, err := OPNsenseMeshPreparationCandidate(scope, published)
		if err != nil || !bytes.Equal(newCandidate, candidate) {
			t.Fatalf("published policy changed the first native candidate: %v", err)
		}
		publishedJob := job
		publishedJob.OPNsenseMesh = &published
		if !ValidateOPNsenseMeshPreparation(publishedJob, raw) {
			t.Fatal("signed preparation for a fresh scope on a published policy did not validate")
		}
		published.WithdrawSources = []domain.OPNsensePolicySource{source}
		if _, err := OPNsenseMeshPreparationCandidate(scope, published); err == nil || ValidateOPNsenseMeshPreparation(publishedJob, raw) {
			t.Fatal("first preparation accepted a withdrawal")
		}
	})
	t.Run("installed LAN policy with an enrolled WireGuard resolver", func(t *testing.T) {
		lan := probe
		lan.Source.Source = netip.MustParsePrefix("10.64.20.13/32")
		resolver := &domain.OPNsenseDNSResolver{Scope: domain.DNSResolverScope{
			Node: scope, IngressPointID: "node", ResolverID: "resolver", Generation: 1,
		}, IngressDevice: model.Sources[1].Device, IdleTimeoutSeconds: 300}
		nativeTemplate := sealed
		templateModel := model
		templateModel.Sources = append(append([]domain.OPNsensePolicySource(nil), model.Sources...), lan.Source)
		templateModel.DNSResolver = resolver
		templateProgram, err := CompileOPNsensePolicyProgram(model.TenantID, policy, templateModel)
		if err != nil {
			t.Fatal(err)
		}
		nativeTemplate.Program = templateProgram
		nativeTemplate.NativeCandidateDigest = policyDigest(RenderOPNsensePolicy(templateProgram))
		local := sealed
		localModel := model
		localModel.Sources, localModel.Egresses = model.Sources[:1], nil
		localProgram, err := CompileOPNsensePolicyProgram(model.TenantID, policy, localModel)
		if err != nil {
			t.Fatal(err)
		}
		local.Program = localProgram
		local.NativeCandidateDigest = policyDigest(RenderOPNsensePolicy(localProgram))
		_, signer, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		proof, err := domain.SignOPNsenseInstallation(domain.OPNsenseInstallation{
			SchemaVersion: domain.OPNsenseReceiptVersion, AuthorityID: "authority",
			Permit: domain.OPNsensePlanPermit{NodeRecoveryScope: scope, ReleaseResourceID: domain.EnrolledPolicyTargetResourceID(scope),
				TargetRevision: 1, InputGeneration: 2, NodeFence: 1, ArtifactDigest: digest},
			RulesDigest: digest, ManagementDigest: digest,
		}, signer)
		if err != nil {
			t.Fatal(err)
		}
		pinned, err := json.Marshal(OPNsensePolicyCapabilities{SchemaVersion: OPNsensePolicyCapabilitiesSchema, Preparation: local})
		if err != nil {
			t.Fatal(err)
		}
		wg := probe
		wg.Source = model.Sources[1]
		for _, tc := range []struct {
			name   string
			probe  domain.OPNsenseMeshProbe
			active bool
		}{{"LAN path leaves the resolver unused", lan, false}, {"WireGuard path uses the enrolled resolver", wg, true}} {
			t.Run(tc.name, func(t *testing.T) {
				input := domain.OPNsenseMeshPreparation{PolicyResourceID: "policy", Probe: &tc.probe,
					InitialLocal: &proof, InitialTemplate: &nativeTemplate, Prior: local}
				job := domain.PolicyPreparationJob{Scope: scope, OPNsenseMesh: &input,
					Baseline: domain.CompilationInputs{Capabilities: domain.Snapshot{Content: pinned}}}
				previous, next, err := ProjectInitialOPNsenseMesh(job)
				if err != nil {
					t.Fatalf("prepare the disjoint path alongside the installed LAN policy: %v", err)
				}
				if !reflect.DeepEqual(previous, local) || !reflect.DeepEqual(next.Model.DNSResolver, resolver) ||
					ValidOPNsenseDNSResolver(next.Model) != tc.active ||
					!reflect.DeepEqual(next.Rules[:len(localProgram.Rules)], localProgram.Rules) {
					t.Fatal("the candidate lost the signed baseline, its LAN rules, or the scoped resolver")
				}
				prepared := local
				prepared.Program = next
				prepared.MeshLocal = &domain.OPNsenseMeshLocalBaseline{Installation: proof, Program: localProgram}
				prepared.GroupBeforeDigest = local.CandidateGroupDigest
				prepared.NativeCandidateDigest = policyDigest(RenderOPNsensePolicy(next))
				capabilities, err := json.Marshal(OPNsensePolicyCapabilities{SchemaVersion: OPNsensePolicyCapabilitiesSchema,
					Preparation: prepared, EnrolledExecutionVerified: true})
				if err != nil || !ValidateOPNsenseMeshPreparation(job, capabilities) {
					t.Fatal("the disjoint mesh candidate rejected its unchanged local baseline")
				}
				if tc.active {
					return
				}
				successor, err := OPNsenseMeshProbeProgram(next, wg, exit)
				if err != nil || !ValidOPNsenseDNSResolver(successor.Model) {
					t.Fatalf("the second release could not use the enrolled resolver: %v", err)
				}
			})
		}
	})
	probe.Source.Source = netip.MustParsePrefix("10.64.20.99/32")
	if _, _, err := ProjectInitialOPNsenseMesh(job); err == nil {
		t.Fatal("accepted a device outside the registered target")
	}
}

func TestOPNsenseMeshWithdrawalPreservesRetainedRulesAndBoundsProtection(t *testing.T) {
	model, policy := opnsensePolicyFixture()
	prior, err := CompileOPNsensePolicyProgram(model.TenantID, policy, model)
	if err != nil {
		t.Fatal(err)
	}
	removed := model.Sources[1]
	candidate, err := OPNsenseMeshWithdrawalProgram(prior, []domain.OPNsensePolicySource{removed})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(candidate.Model.Sources, prior.Model.Sources[:1]) ||
		!reflect.DeepEqual(candidate.Model.Egresses, prior.Model.Egresses[:1]) {
		t.Fatal("unexpected device or egress scope in the successor")
	}
	for i, rule := range candidate.Rules {
		if rule.SubjectID == removed.SubjectID || !reflect.DeepEqual(rule, prior.Rules[i]) {
			t.Fatal("withdrawal changed a retained rule or kept a retired rule")
		}
	}
	preparation := domain.OPNsensePolicyPreparation{Program: candidate, WithdrawFrom: &prior, TransitionGroupDigest: strings.Repeat("a", 64)}
	transition, transitionErr := OPNsensePolicyTransitionProtection(preparation)
	steady, steadyErr := OPNsensePolicyProtectionProgram(preparation)
	if transitionErr != nil || steadyErr != nil || !reflect.DeepEqual(transition.Model.Sources, prior.Model.Sources) ||
		!reflect.DeepEqual(steady.Model.Sources, candidate.Model.Sources) || !validOPNsenseWithdrawalPreparation(preparation) {
		t.Fatal("staged and steady protection did not preserve their respective ingress scopes")
	}
	preparation.Program.Rules[0].RuleID = "changed"
	if validOPNsenseWithdrawalPreparation(preparation) {
		t.Fatal("accepted a withdrawal that changed a retained rule")
	}
	removed.InterfaceKey = "other"
	if _, err := OPNsenseMeshWithdrawalProgram(prior, []domain.OPNsensePolicySource{removed}); err == nil {
		t.Fatal("accepted an unrelated source")
	}
	retired, err := OPNsenseMeshWithdrawalProgram(prior, model.Sources)
	if err != nil || !OPNsensePolicyRemovalMatches(retired, prior) || len(retired.Rules) != 0 {
		t.Fatalf("the final withdrawal must restore the neutral lease: %v", err)
	}
}

func opnsensePolicyFixture() (domain.OPNsensePolicyModel, domain.Policy) {
	prefix := netip.MustParsePrefix
	addr := netip.MustParseAddr
	model := domain.OPNsensePolicyModel{TenantID: "tenant", NodeID: "node", NamespaceID: "root", SystemVersion: domain.OPNsenseScopedRuleVersion,
		Lease:    domain.OPNsensePolicyLease{ID: "clients", AnchorUUID: "12345678-1234-5678-9234-123456789abc", Sequence: 10000},
		Scope:    domain.LinuxBlockScope{SchemaVersion: domain.LinuxBlockScopeVersion, InternetDestinations: []netip.Prefix{prefix("0.0.0.0/0")}, InternalDestinations: []netip.Prefix{prefix("10.0.0.0/8"), prefix("172.16.0.0/12"), prefix("192.168.0.0/16")}, ManagementDestinations: []netip.Prefix{prefix("198.51.100.0/24")}},
		Sources:  []domain.OPNsensePolicySource{{SubjectID: "domestic", InterfaceKey: "lan", Device: "vtnet2", Source: prefix("10.64.20.11/32")}, {SubjectID: "global", InterfaceKey: "opt3", Device: "wg1", Source: prefix("10.66.20.11/32")}},
		Egresses: []domain.OPNsensePolicyEgress{{ID: "direct", Gateway: domain.OPNsenseGateway{Name: "WAN", InterfaceKey: "wan", Device: "vtnet1", NextHop: addr("198.51.100.1")}, MinimumMTU: 1500}, {ID: "proxy", Gateway: domain.OPNsenseGateway{Name: "PROXY", InterfaceKey: "opt4", Device: "wg2", NextHop: addr("10.67.1.2")}, MinimumMTU: 1280}}}
	block := domain.Action{Kind: domain.ActionBlock}
	policy := domain.Policy{Default: &block, Rules: []domain.Rule{{ID: "domestic", Order: 1, Match: domain.Match{Sources: []netip.Prefix{prefix("10.64.20.11/32")}, Destinations: []netip.Prefix{prefix("203.0.113.10/32")}}, Action: domain.Action{Kind: domain.ActionRoute, Egress: "direct"}}, {ID: "global", Order: 2, Match: domain.Match{Sources: []netip.Prefix{prefix("10.66.20.11/32")}}, Action: domain.Action{Kind: domain.ActionRoute, Egress: "proxy"}}}}
	return model, policy
}

func TestOPNsensePolicyPublicationBindsNativePreparationAndScopedProjection(t *testing.T) {
	m, _ := opnsensePolicyFixture()
	intent := []byte(`{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"block"},"addressGroups":[],"rules":[{"id":"global","order":1,"match":{"sources":["10.66.20.11/32"]},"action":{"kind":"route","egress":"proxy"}}]}`)
	snapshot := func(kind domain.SnapshotKind, raw []byte) domain.Snapshot {
		return domain.Snapshot{Kind: kind, Version: "v1", Content: raw, Digest: policyDigest(raw)}
	}
	ir, err := AnalyzeIntentSnapshot("tenant", snapshot(domain.SnapshotIntent, intent))
	if err != nil {
		t.Fatal(err)
	}
	program, err := CompileOPNsensePolicyProgram("tenant", ir.Resolved.Policy, m)
	if err != nil {
		t.Fatal(err)
	}
	p := domain.OPNsensePolicyPreparation{SchemaVersion: domain.OPNsensePolicyPreparationVersion, Program: program,
		OriginalRows: []string{`<rule uuid="12345678-1234-5678-9234-123456789abc"></rule>`}, CandidateGroupDigest: strings.Repeat("a", 64), ProtectionGroupDigest: strings.Repeat("b", 64), GroupBeforeDigest: strings.Repeat("c", 64), ExternalModelDigest: strings.Repeat("d", 64), NativeUnmanagedDigest: strings.Repeat("e", 64), NativeBeforeDigest: strings.Repeat("f", 64), NativeCandidateDigest: policyDigest(RenderOPNsensePolicy(program)), PathDigest: strings.Repeat("1", 64)}
	caps := OPNsensePolicyCapabilities{SchemaVersion: OPNsensePolicyCapabilitiesSchema, Preparation: p}
	capRaw, _ := json.Marshal(caps)
	inventory := []byte(`{"schemaVersion":"switchyard.compile-inventory.v1","complete":true,"ingress":[{"tenantId":"tenant","subjectId":"domestic","nodeId":"node","namespaceId":"root","interface":"vtnet2","sources":["10.64.20.11/32"]},{"tenantId":"tenant","subjectId":"global","nodeId":"node","namespaceId":"root","interface":"wg1","sources":["10.66.20.11/32"]}]}`)
	inputs := []domain.Snapshot{snapshot(domain.SnapshotIntent, intent), snapshot(domain.SnapshotInventory, inventory), snapshot(domain.SnapshotCapabilities, capRaw), snapshot(domain.SnapshotSources, []byte(`{"schemaVersion":"switchyard.compile-rule-sources.v1","tenantId":"tenant","sources":[]}`))}
	raw, hash, err := CompileArtifact("tenant", OPNsensePolicyReleaseCompiler, inputs)
	if err != nil {
		t.Fatal(err)
	}
	node, err := ProjectOPNsenseRouteArtifact(raw, "tenant", "node", "root", hash)
	if err != nil || VerifyOPNsenseNodeArtifact(node, "tenant", "node", "root", hash) != nil {
		t.Fatal("scoped artifact did not verify", err)
	}
	query := PublishedTrafficQuery{NodeID: "node", NamespaceID: "root", RoleID: "global", IngressPointID: "wireguard",
		SubjectID: "global", Interface: "wg1", Flow: domain.Flow{Source: netip.MustParseAddr("10.66.20.11"),
			Destination: netip.MustParseAddr("203.0.113.20"), Protocol: new(uint8(17)), DestinationPort: new(uint16(443))}}
	if view, err := InspectPublishedTraffic(raw, "tenant", "policy", hash, query); err != nil || len(view.Sources) != 1 ||
		view.Explanation.Disposition != domain.ActionRoute || view.EgressID != "proxy" || view.Explanation.NativePFRule == nil {
		t.Fatalf("unexpected PF explanation: %+v, %v", view, err)
	}
	query.SubjectID, query.Interface, query.Flow.Source = "domestic", "vtnet2", netip.MustParseAddr("10.64.20.11")
	if view, err := InspectPublishedTraffic(raw, "tenant", "policy", hash, query); err != nil || view.Unavailable != "source-not-managed" {
		t.Fatalf("selected role exposed a different device: %+v, %v", view, err)
	}
	if _, err := ProjectOPNsenseRouteArtifact(raw, "tenant", "other", "root", hash); err == nil {
		t.Fatal("another node could project the release")
	}
	egresses, err := InventoryEgressCatalog("tenant", OPNsensePolicyReleaseCompiler, inputs)
	if err != nil || len(egresses) != 2 {
		t.Fatal("registered exits missing from catalogue", err)
	}
	caps.Preparation.ExternalModelDigest = strings.Repeat("2", 64)
	changed, _ := json.Marshal(caps)
	inputs[2] = snapshot(domain.SnapshotCapabilities, changed)
	_, next, err := CompileArtifact("tenant", OPNsensePolicyReleaseCompiler, inputs)
	if err != nil || hash == next {
		t.Fatal("native model proof did not bind the release", err)
	}
	inputs[1] = snapshot(domain.SnapshotInventory, []byte(strings.Replace(string(inventory), "10.64.20.11/32", "10.64.20.12/32", 1)))
	if _, _, err := CompileArtifact("tenant", OPNsensePolicyReleaseCompiler, inputs); err == nil {
		t.Fatal("unobserved client source compiled")
	}
	inputs[1] = snapshot(domain.SnapshotInventory, inventory)
	caps.Preparation.Program.Rules[0].Action = domain.ActionRoute
	caps.Preparation.NativeCandidateDigest = policyDigest(RenderOPNsensePolicy(caps.Preparation.Program))
	changed, _ = json.Marshal(caps)
	inputs[2] = snapshot(domain.SnapshotCapabilities, changed)
	if _, _, err := CompileArtifact("tenant", OPNsensePolicyReleaseCompiler, inputs); err == nil {
		t.Fatal("native program differing from intent compiled")
	}
}

func TestOPNsensePolicyDownstreamCIDRSourceAndTables(t *testing.T) {
	prefix := netip.MustParsePrefix
	addr := netip.MustParseAddr
	model := domain.OPNsensePolicyModel{
		TenantID: "tenant", NodeID: "opnsense", NamespaceID: "root",
		SystemVersion: domain.OPNsenseScopedRuleVersion,
		Lease:         domain.OPNsensePolicyLease{ID: "downstream", AnchorUUID: "12345678-1234-5678-9234-123456789abc", Sequence: 10000},
		Scope: domain.LinuxBlockScope{
			SchemaVersion:          domain.LinuxBlockScopeVersion,
			InternetDestinations:   []netip.Prefix{prefix("0.0.0.0/0")},
			InternalDestinations:   []netip.Prefix{prefix("10.0.0.0/8"), prefix("172.16.0.0/12"), prefix("192.168.0.0/16")},
			ManagementDestinations: []netip.Prefix{prefix("192.168.1.1/32")},
		},
		Sources: []domain.OPNsensePolicySource{
			{SubjectID: "pve_lan", InterfaceKey: "lan", Device: "vtnet1", Source: prefix("192.168.10.0/24")},
		},
		Egresses: []domain.OPNsensePolicyEgress{
			{ID: "wan", Gateway: domain.OPNsenseGateway{Name: "WAN_GW", InterfaceKey: "wan", Device: "vtnet0", NextHop: addr("192.168.1.1")}, MinimumMTU: 1500},
		},
	}
	wan := domain.Action{Kind: domain.ActionRoute, Egress: "wan"}
	smallPolicy := domain.Policy{
		Default: &wan,
		Rules: []domain.Rule{
			{ID: "lan-wan", Order: 1, Match: domain.Match{Sources: []netip.Prefix{prefix("192.168.10.0/24")}, Destinations: []netip.Prefix{prefix("203.0.113.0/24")}}, Action: wan},
		},
	}
	smallProgram, err := CompileOPNsensePolicyProgram("tenant", smallPolicy, model)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(RenderOPNsensePolicy(smallProgram)), "from 192.168.10.0/24 to ") {
		t.Fatalf("expected CIDR source in rendered PF rule, got:\n%s", RenderOPNsensePolicy(smallProgram))
	}

	largePolicy := domain.Policy{
		Default: &wan,
		Rules: []domain.Rule{
			{ID: "bulk", Order: 1, Match: domain.Match{Sources: []netip.Prefix{prefix("192.168.10.0/24")}, Destinations: largePrefixList(300)}, Action: wan},
		},
	}
	largeProgram, err := CompileOPNsensePolicyProgram("tenant", largePolicy, model)
	if err != nil {
		t.Fatal(err)
	}
	renderedLarge := string(RenderOPNsensePolicy(largeProgram))
	if !strings.Contains(renderedLarge, "table <sy_pt_") || !strings.Contains(renderedLarge, "from 192.168.10.0/24 to <sy_pt_") {
		t.Fatalf("expected table-backed CIDR source in rendered PF rule, got:\n%s", renderedLarge)
	}

	// Partial source predicate overlap must be rejected in both small and large paths.
	partial := domain.Policy{
		Default: &wan,
		Rules: []domain.Rule{
			{ID: "host-subset", Order: 1, Match: domain.Match{Sources: []netip.Prefix{prefix("192.168.10.50/32")}, Destinations: []netip.Prefix{prefix("203.0.113.0/24")}}, Action: wan},
		},
	}
	if _, err := CompileOPNsensePolicyProgram("tenant", partial, model); err == nil {
		t.Fatal("accepted partial source overlap on small CIDR policy")
	}
	partialLarge := domain.Policy{
		Default: &wan,
		Rules: []domain.Rule{
			{ID: "host-subset", Order: 1, Match: domain.Match{Sources: []netip.Prefix{prefix("192.168.10.50/32")}, Destinations: largePrefixList(300)}, Action: wan},
		},
	}
	if _, err := CompileOPNsensePolicyProgram("tenant", partialLarge, model); err == nil {
		t.Fatal("accepted partial source overlap on table-backed CIDR policy")
	}

	// Overlapping Sources on the same device must be rejected.
	overlap := model
	overlap.Sources = append(append([]domain.OPNsensePolicySource(nil), model.Sources...),
		domain.OPNsensePolicySource{SubjectID: "one_host", InterfaceKey: "lan", Device: "vtnet1", Source: prefix("192.168.10.50/32")})
	if _, err := CompileOPNsensePolicyProgram("tenant", smallPolicy, overlap); err == nil {
		t.Fatal("accepted overlapping sources on the same device")
	}
}
