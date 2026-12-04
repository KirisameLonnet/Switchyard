package compiler

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func TestOPNsenseDNSPublicationPinsPreparationAndGroupVersion(t *testing.T) {
	model, policy := opnsensePolicyFixture()
	model.Sources = model.Sources[:1]
	model.DNSResolver = &domain.OPNsenseDNSResolver{Scope: domain.DNSResolverScope{
		Node: domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "node", NamespaceID: "root"}, IngressPointID: "lan", ResolverID: "resolver", Generation: 1,
	}, IngressDevice: "vtnet2", IdleTimeoutSeconds: 3600}
	m, err := NewDNSDomainMatcher(domain.DNSDomainGroup{Version: domain.DNSGroupVersion{TenantID: "tenant", LibraryID: "library", GroupID: "example", Revision: 1},
		Include: []domain.DNSDomainPattern{{Kind: domain.DNSSuffix, Name: "example.test"}}})
	if err != nil {
		t.Fatal(err)
	}
	group := m.Group()
	ref := map[string]any{"tenantId": group.Version.TenantID, "libraryId": group.Version.LibraryID,
		"groupId": group.Version.GroupID, "revision": "1", "sha256": group.Version.Digest}
	refBytes, _ := json.Marshal(ref)
	draft := []byte(`{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"block"},"addressGroups":[],"rules":[{"id":"route","order":1,"match":{"destinationDomainGroups":[` +
		string(refBytes) + `]},"action":{"kind":"route","egress":"direct"}}]}`)
	snapshot := func(kind domain.SnapshotKind, raw []byte) domain.Snapshot {
		return domain.Snapshot{Kind: kind, Version: "v1", Content: raw, Digest: policyDigest(raw)}
	}
	prepare := func(program domain.OPNsensePolicyProgram) domain.OPNsensePolicyPreparation {
		digest := strings.Repeat("a", 64)
		return domain.OPNsensePolicyPreparation{SchemaVersion: domain.OPNsensePolicyPreparationVersion, Program: program,
			OriginalRows:         []string{`<rule uuid="12345678-1234-5678-9234-123456789abc"></rule>`},
			CandidateGroupDigest: digest, ProtectionGroupDigest: digest, GroupBeforeDigest: digest, ExternalModelDigest: digest,
			NativeUnmanagedDigest: digest, NativeBeforeDigest: digest, NativeCandidateDigest: policyDigest(RenderOPNsensePolicy(program)), PathDigest: digest}
	}
	baseline, err := CompileOPNsensePolicyProgram("tenant", domain.Policy{Default: policy.Default}, model)
	if err != nil {
		t.Fatal(err)
	}
	initial := OPNsensePolicyCapabilities{SchemaVersion: OPNsensePolicyCapabilitiesSchema, Preparation: prepare(baseline)}
	capBytes, _ := json.Marshal(initial)
	inputs := domain.CompilationInputs{TenantID: "tenant", Capabilities: snapshot(domain.SnapshotCapabilities, capBytes),
		Inventory: snapshot(domain.SnapshotInventory, []byte(`{"schemaVersion":"switchyard.compile-inventory.v1","complete":true,"ingress":[{"tenantId":"tenant","subjectId":"domestic","nodeId":"node","namespaceId":"root","interface":"vtnet2","sources":["10.64.20.11/32"]}]}`)),
		Sources:   snapshot(domain.SnapshotSources, []byte(`{"schemaVersion":"switchyard.compile-rule-sources.v1","tenantId":"tenant","sources":[]}`))}
	for _, seconds := range []uint32{60, 3599} {
		legacyResolver := *model.DNSResolver
		legacyResolver.IdleTimeoutSeconds = seconds
		legacy := initial
		legacy.Preparation.Program.Model.DNSResolver = &legacyResolver
		legacyBytes, _ := json.Marshal(legacy)
		legacyInputs := inputs
		legacyInputs.Capabilities = snapshot(domain.SnapshotCapabilities, legacyBytes)
		refs, err := OPNsenseDNSPreparationReferences(legacyInputs, draft)
		var diagnostic CompileDiagnostic
		if len(refs) != 0 || !errors.As(err, &diagnostic) || diagnostic.Code != OPNsenseDNSAliasExpiryUnsupported {
			t.Fatalf("%d seconds: got references %v and error %v", seconds, refs, err)
		}
		mesh := domain.PolicyPreparationJob{OPNsenseMesh: &domain.OPNsenseMeshPreparation{
			PolicyRevision: 1, DNS: &domain.OPNsenseMeshDNSSelection{Group: group}, Prior: legacy.Preparation,
		}}
		err = ValidateNewOPNsenseMeshDNSPreparation(mesh)
		if !errors.As(err, &diagnostic) || diagnostic.Code != OPNsenseDNSAliasExpiryUnsupported {
			t.Fatalf("%d seconds: mesh preflight got %v", seconds, err)
		}
		legacyJob := domain.PolicyPreparationJob{Baseline: legacyInputs, Candidate: draft, OPNsenseDNSGroups: []domain.DNSDomainGroup{group}}
		if _, err := OPNsenseDNSPreparationProgram(legacyJob, legacy); err != nil {
			t.Fatalf("%d seconds: historical signed declaration no longer reconstructs: %v", seconds, err)
		}
	}
	if refs, err := OPNsenseDNSPreparationReferences(inputs, draft); err != nil || len(refs) != 1 || refs[0] != group.Version {
		t.Fatalf("preparation lost version reference: %v %v", refs, err)
	}
	mesh := domain.PolicyPreparationJob{OPNsenseMesh: &domain.OPNsenseMeshPreparation{
		PolicyRevision: 1, DNS: &domain.OPNsenseMeshDNSSelection{Group: group}, Prior: initial.Preparation,
	}}
	if err := ValidateNewOPNsenseMeshDNSPreparation(mesh); err != nil {
		t.Fatal(err)
	}
	job := domain.PolicyPreparationJob{Baseline: inputs, Candidate: draft, OPNsenseDNSGroups: []domain.DNSDomainGroup{group}}
	if _, err := ResolvePreparationIntent(job); err != nil {
		t.Fatal(err)
	}
	next, err := OPNsenseDNSPreparationProgram(job, initial)
	if err != nil {
		t.Fatal(err)
	}
	prepared := prepare(next)
	if ValidOPNsensePolicyPreparation(prepared) {
		t.Fatal("accepted DNS rule publication with no resolver transition")
	}
	digest := strings.Repeat("b", 64)
	prepared.DNS = &domain.OPNsenseDNSChange{Native: domain.OPNsenseDNSBaseline{BaselineSHA256: digest, CandidateIncludeSHA256: digest, ExternalSHA256: digest}}
	prepared.DNS.Provision = []string{"sy_dns_" + strings.Repeat("a", 24)}
	if ValidOPNsensePolicyPreparation(prepared) {
		t.Fatal("a signed preparation could provision an unrelated alias")
	}
	alias, _ := OPNsenseDNSAliasIdentity(model.DNSResolver.Scope, group.Version)
	prepared.DNS.Provision = []string{alias}
	capBytes, _ = json.Marshal(OPNsensePolicyCapabilities{SchemaVersion: OPNsensePolicyCapabilitiesSchema, Preparation: prepared})
	if !ValidatePolicyPreparation(job, capBytes) {
		t.Fatal("valid signed job result did not bind its candidates")
	}
	snapshots := []domain.Snapshot{snapshot(domain.SnapshotIntent, draft), inputs.Inventory, snapshot(domain.SnapshotCapabilities, capBytes), inputs.Sources}
	catalogInputs := append([]domain.Snapshot(nil), snapshots...)
	catalogInputs[0] = snapshot(domain.SnapshotIntent, []byte(`{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"block"},"addressGroups":[],"rules":[]}`))
	if rows, err := InventoryEgressCatalog("tenant", OPNsensePolicyReleaseCompiler, catalogInputs); err != nil || len(rows) != len(model.Egresses) {
		t.Fatalf("installed DNS policy hid its egress candidates: %v %v", rows, err)
	}
	raw, hash, err := CompileArtifact("tenant", OPNsensePolicyReleaseCompiler, snapshots)
	if err != nil {
		t.Fatal(err)
	}
	artifact, err := ProjectOPNsenseRouteArtifact(raw, "tenant", "node", "root", hash)
	if err != nil || VerifyOPNsenseNodeArtifact(artifact, "tenant", "node", "root", hash) != nil {
		t.Fatal("scoped signed artifact did not verify", err)
	}
	legacyResolver := *model.DNSResolver
	legacyResolver.IdleTimeoutSeconds = 60
	legacyPrepared := prepared
	legacyPrepared.Program.Model.DNSResolver = &legacyResolver
	legacyBytes, _ := json.Marshal(OPNsensePolicyCapabilities{SchemaVersion: OPNsensePolicyCapabilitiesSchema, Preparation: legacyPrepared})
	legacySnapshots := append([]domain.Snapshot(nil), snapshots...)
	legacySnapshots[2] = snapshot(domain.SnapshotCapabilities, legacyBytes)
	_, _, err = CompileArtifact("tenant", OPNsensePolicyReleaseCompiler, legacySnapshots)
	var diagnostic CompileDiagnostic
	if !errors.As(err, &diagnostic) || diagnostic.Code != OPNsenseDNSAliasExpiryUnsupported {
		t.Fatalf("previously prepared subhour policy generated new release: %v", err)
	}
	result, err := InspectPublishedTraffic(raw, "tenant", "policy", hash, PublishedTrafficQuery{NodeID: "node", NamespaceID: "root", RoleID: "domestic",
		IngressPointID: "lan", SubjectID: "domestic", Interface: "vtnet2", Flow: domain.Flow{Source: netip.MustParseAddr("10.64.20.11"),
			Destination: netip.MustParseAddr("203.0.113.11"), Protocol: new(uint8(17)), DestinationPort: new(uint16(443))}})
	if err != nil || result.Unavailable != "dns-membership-unobserved" || result.EgressID != "" {
		t.Fatalf("diagnostic guessed from static scope: %+v, %v", result, err)
	}
	snapshots[0] = snapshot(domain.SnapshotIntent, []byte(strings.Replace(string(draft), `"revision":"1"`, `"revision":"2"`, 1)))
	if _, _, err := CompileArtifact("tenant", OPNsensePolicyReleaseCompiler, snapshots); err == nil {
		t.Fatal("different group version reused the prepared release")
	}

	removed, err := OPNsenseMeshWithdrawalProgram(next, model.Sources)
	if err != nil || removed.DNS != nil || !OPNsensePolicyRemovalMatches(removed, next) {
		t.Fatalf("the final mesh withdrawal did not remove the DNS policy: %v", err)
	}
	withdrawal := domain.OPNsensePolicyPreparation{Program: removed,
		Removal: &domain.OPNsensePolicyRemoval{Predecessor: next},
		DNS: &domain.OPNsenseDNSChange{Previous: next.DNS, Native: domain.OPNsenseDNSBaseline{
			BaselineSHA256: digest, CurrentIncludeSHA256: digest, ExternalSHA256: digest,
		}}}
	if !validOPNsenseDNSChange(withdrawal) || !validOPNsensePreparedDNSResolver(withdrawal) {
		t.Fatal("withdrawing the last source lost the signed resolver predecessor")
	}
	withdrawal.DNS.Previous = nil
	if validOPNsenseDNSChange(withdrawal) {
		t.Fatal("accepted withdrawing DNS without the installed DNS program")
	}
}

func TestOPNsenseDNSPolicyKeepsOrderedAliasesWithinTheStaticScope(t *testing.T) {
	model, _ := opnsensePolicyFixture()
	model.Sources = model.Sources[:1]
	first := domain.DNSGroupVersion{TenantID: "tenant", LibraryID: "library", GroupID: "first", Revision: 1, Digest: strings.Repeat("a", 64)}
	second := first
	second.GroupID = "second"
	resolver := domain.DNSResolverScope{Node: domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "node", NamespaceID: "root"},
		IngressPointID: "lan", ResolverID: "dns", Generation: 1}
	analysis := domain.IntentAnalysis{Resolved: domain.ResolvedPolicy{TenantID: "tenant", Policy: domain.Policy{
		Default: &domain.Action{Kind: domain.ActionBlock},
		Rules: []domain.Rule{
			{ID: "second", Order: 20, Match: domain.Match{Destinations: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}},
				Action: domain.Action{Kind: domain.ActionRoute, Egress: "proxy"}},
			{ID: "first", Order: 10, Match: domain.Match{Destinations: []netip.Prefix{
				netip.MustParsePrefix("203.0.113.0/25"), netip.MustParsePrefix("198.51.100.0/24")}},
				Action: domain.Action{Kind: domain.ActionRoute, Egress: "direct"}},
		},
	}}, DNSConditions: []domain.DNSRuleCondition{{RuleID: "first", Groups: []domain.DNSGroupVersion{first}},
		{RuleID: "second", Groups: []domain.DNSGroupVersion{second}}}}
	program, err := CompileOPNsenseDNSPolicyProgram(analysis, model, resolver, "vtnet2")
	if err != nil {
		t.Fatal(err)
	}
	rows := OPNsensePolicyRows(program)
	if len(rows) != 5 {
		t.Fatalf("expected two guarded aliases and one scoped fallback: %v", rows)
	}
	a, _ := OPNsenseDNSAliasIdentity(resolver, first)
	b, _ := OPNsenseDNSAliasIdentity(resolver, second)
	for i, expected := range []struct{ alias, prefix, gateway string }{
		{a, "203.0.113.0/25", "WAN"}, {b, "203.0.113.0/24", "PROXY"},
	} {
		guard, route := rows[2*i], rows[2*i+1]
		if guard["quick"] != "0" || guard["action"] != "block" || guard["destination_net"] != expected.prefix ||
			guard["tag"] == "" || route["tagged"] != guard["tag"] || route["uuid"] == guard["uuid"] ||
			route["destination_net"] != expected.alias || route["action"] != "pass" || route["quick"] != "1" || route["gateway"] != expected.gateway ||
			guard["source_net"] != route["source_net"] || guard["interface"] != route["interface"] {
			t.Fatalf("rule lost its ordered static intersection: guard=%v route=%v", guard, route)
		}
	}
	if rows[0]["tag"] == rows[2]["tag"] || rows[4]["quick"] != "1" || rows[4]["action"] != "block" ||
		strings.Contains(rows[4]["destination_net"], "198.51.100") {
		t.Fatalf("DNS miss leaked or the native scope captured an excluded address: %v", rows)
	}
	if rendered := string(RenderOPNsensePolicy(program)); !strings.Contains(rendered, "to <"+a+">") ||
		!strings.Contains(rendered, "tagged "+rows[0]["tag"]) {
		t.Fatalf("raw PF and automation projections disagree: %s", rendered)
	}
	if _, err := CompileOPNsenseDNSPolicyProgram(analysis, model, resolver, "wg1"); err == nil {
		t.Fatal("accepted a DNS resolver on a different device")
	}
}
