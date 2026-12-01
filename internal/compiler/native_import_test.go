package compiler

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func nativeImportFixture(format string, selections ...string) NativeImportRequest {
	return NativeImportRequest{TenantID: "tenant", NodeID: "node", NamespaceID: "root", Format: format, Selections: selections,
		Subjects: []NativeImportSubject{{Source: netip.MustParsePrefix("10.64.20.15/32"), InterfaceKey: "lan", Device: "eth2"}},
		Egresses: []NativeImportEgress{{ID: "direct", InterfaceKey: "wan", Device: "eth1", NextHop: netip.MustParseAddr("192.0.2.1")}, {ID: "proxy", InterfaceKey: "tun0", Device: "tun0", GatewayName: "EXISTING", NextHop: netip.MustParseAddr("172.19.0.2")}, {ID: "home", InterfaceKey: "tun2", Device: "tun2", NextHop: netip.MustParseAddr("172.19.0.10")}}}
}

var nativeImportBase = []byte(`{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"block"},"addressGroups":[],"rules":[{"id":"independent","order":10,"match":{"sources":["10.64.20.12/32"],"protocols":[6],"destinationPorts":[{"first":443,"last":443}]},"action":{"kind":"route","egress":"direct"}}]}`)

func nativeImportTestPrepare(t *testing.T, req NativeImportRequest, raw string) NativeImportProposal {
	t.Helper()
	req.SourceDigest = policyDigest([]byte(raw))
	proposal, err := PrepareNativePolicyImport(req, []byte(raw), nativeImportBase)
	if err != nil {
		t.Fatal(err)
	}
	if proposal.Installable || proposal.Provenance.Mode != "copy" || proposal.Provenance.SourceDigest != req.SourceDigest {
		t.Fatal("import implied native ownership or installation")
	}
	var base, candidate map[string]json.RawMessage
	_ = json.Unmarshal(nativeImportBase, &base)
	_ = json.Unmarshal(proposal.Candidate, &candidate)
	for _, key := range []string{"defaultAction", "addressGroups"} {
		if string(base[key]) != string(candidate[key]) {
			t.Fatal("independent intent fields were changed")
		}
	}
	var old, next []json.RawMessage
	_ = json.Unmarshal(base["rules"], &old)
	_ = json.Unmarshal(candidate["rules"], &next)
	if string(old[0]) != string(next[0]) {
		t.Fatal("unselected rule conditions were dropped")
	}
	return proposal
}
func TestNativeImportBIRDUsesLongestPrefixAndScopedClients(t *testing.T) {
	raw := `router id 10.64.20.1;
protocol device { scan time 1; }
protocol static existing { ipv4; route 0.0.0.0/0 via "tun0"; route 203.0.113.90/32 via "tun2"; route 203.0.113.0/24 via 192.0.2.1; }
protocol bgp untouched { password "must-never-export"; }`
	p := nativeImportTestPrepare(t, nativeImportFixture("bird-static.v1", "existing"), raw)
	if len(p.Rules) != 3 || p.Rules[0].Action.Egress != "home" || p.Rules[1].Action.Egress != "direct" || p.Rules[2].Action.Egress != "proxy" {
		t.Fatal("native LPM was replaced by declaration order")
	}
	for _, r := range p.Rules {
		if len(r.Match.Sources) != 1 || r.Match.Sources[0].String() != "10.64.20.15/32" {
			t.Fatal("import widened the explicitly selected client scope")
		}
	}
	encoded, _ := json.Marshal(p)
	if strings.Contains(string(encoded), "must-never-export") {
		t.Fatal("unselected secret escaped the import")
	}
}
func TestNativeImportUCIResolvesExistingTableAndRetainsPriority(t *testing.T) {
	raw := "package network\nconfig rule 'existing'\n option src '10.64.20.0/24'\n option priority '96'\n option lookup '204'\nconfig route 'default'\n option interface 'tun0'\n option target '0.0.0.0/0'\n option table '204'\nconfig route 'specific'\n option interface 'wan'\n option target '203.0.113.0/24'\n option gateway '192.0.2.1'\n option table '204'\nconfig interface 'private'\n option private_key 'must-never-export'\n"
	p := nativeImportTestPrepare(t, nativeImportFixture("uci-network.v1", "existing"), raw)
	if len(p.Rules) != 2 || p.Rules[0].Action.Egress != "direct" || p.Rules[1].Action.Egress != "proxy" {
		t.Fatal("table longest-prefix order was lost")
	}
}
func TestNativeImportPFKeepsSourceDestinationProtocolAndPort(t *testing.T) {
	raw := `<opnsense><wireguard><privateKey>must-never-export</privateKey></wireguard><filter><rule><type>pass</type><interface>lan</interface><ipprotocol>inet</ipprotocol><statetype>keep state</statetype><protocol>tcp</protocol><source><address>10.64.20.15</address></source><destination><address>203.0.113.20/32</address><port>443-445</port></destination><gateway>EXISTING</gateway></rule></filter></opnsense>`
	p := nativeImportTestPrepare(t, nativeImportFixture("opnsense-filter.v1", "filter/rule/0"), raw)
	r := p.Rules[0]
	if r.Action.Egress != "proxy" || r.Match.Destinations[0].String() != "203.0.113.20/32" || len(r.Match.Protocols) != 1 || r.Match.Protocols[0] != 6 || r.Match.Ports[0].First != 443 || r.Match.Ports[0].Last != 445 {
		t.Fatal("PF matching or routing semantics changed")
	}
	for _, replacement := range []string{"<source><address>10.64.20.15</address><not>1</not></source>", "<source><address>10.64.20.15</address><port>123</port></source>"} {
		bad := strings.Replace(raw, "<source><address>10.64.20.15</address></source>", replacement, 1)
		req := nativeImportFixture("opnsense-filter.v1", "filter/rule/0")
		req.SourceDigest = policyDigest([]byte(bad))
		if _, err := PrepareNativePolicyImport(req, []byte(bad), nativeImportBase); err == nil {
			t.Fatal("unsupported PF condition was silently dropped")
		}
	}
}
func TestNativeImportRejectsChangedSourcesUnknownSemanticsAndMissingReplacement(t *testing.T) {
	for _, raw := range []string{`protocol static chosen { ipv4; route 0.0.0.0/0 via "tun0"; preference 300; }`, `protocol static chosen { ipv4; route 0.0.0.0/0 via "tun0"; route 0.0.0.0/0 via "tun2"; }`, `protocol static chosen { ipv4 { import all; }; route 0.0.0.0/0 via "tun0"; }`} {
		req := nativeImportFixture("bird-static.v1", "chosen")
		req.SourceDigest = policyDigest([]byte(raw))
		if _, err := PrepareNativePolicyImport(req, []byte(raw), nativeImportBase); err == nil {
			t.Fatal("unrepresentable native route was accepted")
		}
	}
	raw := []byte(`protocol static chosen { ipv4; route 0.0.0.0/0 via "tun0"; }`)
	req := nativeImportFixture("bird-static.v1", "chosen")
	req.SourceDigest = strings.Repeat("0", 64)
	if _, err := PrepareNativePolicyImport(req, raw, nativeImportBase); err == nil {
		t.Fatal("changed native source accepted")
	}
	req.SourceDigest = policyDigest(raw)
	req.ReplaceRuleIDs = []string{"missing"}
	if _, err := PrepareNativePolicyImport(req, raw, nativeImportBase); err == nil {
		t.Fatal("missing replacement silently ignored")
	}
	req.ReplaceRuleIDs = nil
	proposal, err := PrepareNativePolicyImport(req, raw, nativeImportBase)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]json.RawMessage
	_ = json.Unmarshal(proposal.Candidate, &doc)
	doc["nativeImports"] = json.RawMessage(`[{"mode":"adopt"}]`)
	bad, _ := json.Marshal(doc)
	if _, err := AnalyzeIntentSnapshot("tenant", domain.Snapshot{Kind: domain.SnapshotIntent, Version: "v1", Digest: policyDigest(bad), Content: bad}); err == nil {
		t.Fatal("copy provenance could silently grant native ownership")
	}
}

func TestNativeImportReplacesSpecificRuleBeforeExistingCatchAll(t *testing.T) {
	raw := []byte(`<opnsense><filter><rule><type>pass</type><interface>lan</interface><ipprotocol>inet</ipprotocol><statetype>keep state</statetype><source><address>10.64.20.15</address></source><destination><address>203.0.113.20/32</address></destination><gateway>EXISTING</gateway></rule></filter></opnsense>`)
	// Deliberately reverse the JSON array: numeric priority defines execution.
	base := []byte(`{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"block"},"addressGroups":[],"rules":[{"id":"fallback","order":20,"match":{"sources":["10.64.20.15/32"]},"action":{"kind":"route","egress":"direct"}},{"id":"specific","order":10,"match":{"sources":["10.64.20.15/32"],"destinations":["203.0.113.20/32"]},"action":{"kind":"route","egress":"direct"}}]}`)
	req := nativeImportFixture("opnsense-filter.v1", "filter/rule/0")
	req.SourceDigest = policyDigest(raw)
	req.ReplaceRuleIDs = []string{"specific"}
	p, err := PrepareNativePolicyImport(req, raw, base)
	if err != nil {
		t.Fatal(err)
	}
	a, err := AnalyzeIntentSnapshot("tenant", domain.Snapshot{Kind: domain.SnapshotIntent, Version: "v1", Digest: policyDigest(p.Candidate), Content: p.Candidate})
	if err != nil {
		t.Fatal(err)
	}
	decision, err := EvaluatePolicy(a.Resolved.Policy, domain.Flow{Source: netip.MustParseAddr("10.64.20.15"), Destination: netip.MustParseAddr("203.0.113.20")}, map[string]bool{"proxy": true, "direct": true})
	if err != nil || decision.Egress != "proxy" {
		t.Fatal("catch-all shadowed the explicitly replaced native rule", decision, err)
	}
	decision, err = EvaluatePolicy(a.Resolved.Policy, domain.Flow{Source: netip.MustParseAddr("10.64.20.15"), Destination: netip.MustParseAddr("203.0.113.10")}, map[string]bool{"proxy": true, "direct": true})
	if err != nil || decision.Egress != "direct" {
		t.Fatal("independent catch-all semantics changed", decision, err)
	}
}
