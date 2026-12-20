//go:build linux

package openwrt

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func TestPolicyScopeMatchesNativePrefixExpression(t *testing.T) {
	// Captured from the actual ImmortalWrt 24.10.4 nftables 1.1.1 readback.
	raw := []byte(`[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"eth2"}},{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"10.64.10.11"}},{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":{"prefix":{"addr":"10.0.0.0","len":8}}}},{"counter":null},{"return":null}]`)
	var expressions []json.RawMessage
	if json.Unmarshal(raw, &expressions) != nil {
		t.Fatal("invalid native capture")
	}
	rule := compiler.OpenWrtPolicyScopeRule{Interface: "eth2", Source: netip.MustParsePrefix("10.64.10.11/32"), Destination: netip.MustParsePrefix("10.0.0.0/8")}
	expected := append(compiler.OpenWrtPolicyScopeExpressions(rule), map[string]any{"counter": nil}, map[string]any{"return": nil})
	if !matchFW4Expressions(expressions, expected) {
		t.Fatal("valid native scope was classified as an external modification")
	}
	expressions = append(expressions, json.RawMessage(`{"drop":null}`))
	if matchFW4Expressions(expressions, expected) {
		t.Fatal("additional native action was accepted")
	}
}

func TestVerifyPolicyProgramMultiCandidateSelector(t *testing.T) {
	binding, _, group := mosDNSFixture(t)
	uuMatcher, err := compiler.NewDNSDomainMatcher(domain.DNSDomainGroup{
		Version: domain.DNSGroupVersion{TenantID: "tenant-a", LibraryID: "takeover", GroupID: "uu", Revision: 1},
		Include: []domain.DNSDomainPattern{{Kind: domain.DNSSuffix, Name: "uu.test"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	uuGroup := uuMatcher.Group()
	source := netip.MustParsePrefix("192.0.2.2/32")
	gate := &domain.OpenWrtDNSGate{
		Listen:            netip.MustParseAddrPort("127.0.0.1:5335"),
		Upstream:          netip.MustParseAddrPort("127.0.0.1:5355"),
		ProtectedUpstream: netip.MustParseAddrPort("127.0.0.1:5356"),
		Forwarders:        []netip.Addr{netip.MustParseAddr("127.0.0.1")},
	}
	dns := &domain.OpenWrtDNSPolicy{
		Scope:            binding.Scope,
		IngressDevice:    "br-lan",
		ResponseSequence: "answer",
		ClientNetworks:   []netip.Prefix{source},
		TimeoutSeconds:   180,
		Group:            group,
		AdditionalGroups: []domain.DNSDomainGroup{uuGroup},
		RuleOrder:        []string{"route-sel", "route-wan"},
		Gate:             gate,
		Routes: []domain.LinuxDNSBinding{
			{SubjectID: "client", RuleID: "route-sel", Group: group.Version},
			{SubjectID: "client", RuleID: "route-wan", Group: uuGroup.Version},
		},
	}
	model := compiler.OpenWrtPolicyModel{
		NodeID:               "router-a",
		NamespaceID:          "root",
		OwnerTenant:          "tenant-a",
		Distribution:         "ImmortalWrt",
		SystemVersion:        "24.10.4",
		Target:               "x86/64",
		NFTVersion:           "1.1.1",
		Lease:                domain.OpenWrtForwardLease{LeaseID: "roles", NetworkInterface: "lan"},
		ForwardingBaseDigest: strings.Repeat("a", 64),
		ClassifierBaseDigest: strings.Repeat("b", 64),
		DNS:                  dns,
		Sources:              []domain.LinuxForwardBlock{{SubjectID: "client", Source: source, Interface: "br-lan"}},
		Egresses: []compiler.OpenWrtPolicyEgress{
			{ID: "tun4", LeaseID: "tun4", Interface: "tun4", Gateway: netip.MustParseAddr("172.30.4.1"), Mark: 0x10000, Mask: 0xff0000, Table: 10004, LookupPriority: 84, TerminalPriority: 85, MaxPacketBytes: 1380},
			{ID: "tun5", LeaseID: "tun5", Interface: "tun5", Gateway: netip.MustParseAddr("172.30.5.1"), Mark: 0x20000, Mask: 0xff0000, Table: 10005, LookupPriority: 86, TerminalPriority: 87, MaxPacketBytes: 1380},
			{ID: "wan", LeaseID: "wan", Interface: "eth1", Gateway: netip.MustParseAddr("198.18.10.1"), Mark: 0x30000, Mask: 0xff0000, Table: 10003, LookupPriority: 82, TerminalPriority: 83, MaxPacketBytes: 1380},
		},
	}
	policy := domain.Policy{
		Default: &domain.Action{Kind: domain.ActionBlock},
		Rules: []domain.Rule{
			{
				ID:     "route-sel",
				Order:  1,
				Match:  domain.Match{Destinations: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}},
				Action: domain.Action{Kind: domain.ActionRoute, Egress: "tun4", Alternatives: []string{"tun5"}},
			},
			{
				ID:     "route-wan",
				Order:  2,
				Match:  domain.Match{Destinations: []netip.Prefix{netip.MustParsePrefix("198.19.61.0/24")}},
				Action: domain.Action{Kind: domain.ActionRoute, Egress: "wan"},
			},
		},
	}
	p, err := compiler.CompileOpenWrtPolicyProgram("tenant-a", policy, model)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Routing.Selectors) != 1 || len(p.Routing.Selectors[0].Candidates) != 2 {
		t.Fatalf("expected 1 selector with 2 candidates, got %+v", p.Routing.Selectors)
	}
	fragment, err := compiler.RenderOpenWrtPolicy(p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(fragment), " counter goto "+compiler.LinuxSelectorGroupName(p.Routing.Selectors[0].ID)+" comment \"switchyard:roles:class:0\"") {
		t.Fatalf("rendered selector class rule missing counter goto:\n%s", fragment)
	}

	forwardTx, preTx, err := compiler.OpenWrtPolicyTransactions(p)
	if err != nil {
		t.Fatal(err)
	}
	buildDump := func(raw []byte, chainName string, classification bool) fw4ChainDump {
		t.Helper()
		var tx struct {
			Entries []struct {
				Add *struct {
					Rule struct {
						Expr []map[string]any `json:"expr"`
					} `json:"rule"`
				} `json:"add"`
			} `json:"nftables"`
		}
		if err := json.Unmarshal(raw, &tx); err != nil {
			t.Fatal(err)
		}
		var entries []map[string]any
		entries = append(entries, map[string]any{"metainfo": map[string]any{"json_schema_version": 1}})
		entries = append(entries, map[string]any{"chain": map[string]any{"family": "inet", "table": "fw4", "name": chainName}})
		addRule := func(comment string, expr []map[string]any) {
			entries = append(entries, map[string]any{"rule": map[string]any{
				"family":  "inet",
				"table":   "fw4",
				"chain":   chainName,
				"comment": comment,
				"expr":    expr,
			}})
		}
		slot := 0
		for i, route := range p.Routing.Routes {
			if !classification {
				if g, ok := compiler.SelectorOf(p.Routing, route); ok {
					for range g.Candidates {
						expr := slices.Clone(tx.Entries[1+slot].Add.Rule.Expr)
						verdict := expr[len(expr)-1]
						expr = append(expr[:len(expr)-1], map[string]any{"counter": nil}, verdict)
						addRule(fmt.Sprintf("switchyard:roles:route:%d", i), expr)
						slot++
					}
					continue
				}
			}
			expr := slices.Clone(tx.Entries[1+slot].Add.Rule.Expr)
			if classification {
				if _, ok := compiler.SelectorOf(p.Routing, route); !ok {
					mark := fw4Meta("mark")
					var retained any = mark
					if route.Mark != route.Mask {
						retained = map[string]any{"&": []any{mark, float64(^route.Mask | route.Mark)}}
					}
					for _, e := range expr {
						if mangle, ok := e["mangle"].(map[string]any); ok {
							mangle["value"] = map[string]any{"|": []any{retained, float64(route.Mark)}}
						}
					}
				}
			}
			verdict := expr[len(expr)-1]
			expr = append(expr[:len(expr)-1], map[string]any{"counter": nil}, verdict)
			kind := "route"
			if classification {
				kind = "class"
			}
			addRule(fmt.Sprintf("switchyard:roles:%s:%d", kind, i), expr)
			slot++
		}
		if !classification {
			for i, rule := range compiler.OpenWrtPolicyScopeRules(p, false) {
				expr := append(compiler.OpenWrtPolicyScopeExpressions(rule), map[string]any{"counter": nil}, map[string]any{"drop": nil})
				addRule(fmt.Sprintf("switchyard:roles:unmatched:%d", i), expr)
			}
			for i, key := range compiler.OpenWrtDNSGateGuards(p) {
				addRule(fmt.Sprintf("switchyard:roles:dns-guard:%d", i), compiler.OpenWrtDNSGateGuardExpressions(key))
			}
		}
		blob, err := json.Marshal(map[string]any{"nftables": entries})
		if err != nil {
			t.Fatal(err)
		}
		var dump fw4ChainDump
		if err := json.Unmarshal(blob, &dump); err != nil {
			t.Fatal(err)
		}
		return dump
	}

	forward := buildDump(forwardTx, "swy_roles", false)
	classifier := buildDump(preTx, "swy_roles_cls", true)
	if err := verifyPolicyProgram(p, forward, classifier); err != nil {
		t.Fatalf("multi-candidate selector readback rejected valid chains: %v", err)
	}
	// Verify dropping one expanded candidate rule fails readback.
	badForward := forward
	badForward.Entries = slices.Delete(slices.Clone(forward.Entries), 2, 3)
	if err := verifyPolicyProgram(p, badForward, classifier); err == nil {
		t.Fatal("missing candidate forward rule was accepted")
	}
	// Verify removing counter from selector goto classification rule fails readback.
	badClassifier := classifier
	badClassifier.Entries = slices.Clone(classifier.Entries)
	var withoutCounter []json.RawMessage
	for _, raw := range badClassifier.Entries[2].Rule.Expr {
		if string(raw) != `{"counter":null}` {
			withoutCounter = append(withoutCounter, raw)
		}
	}
	badRule := *badClassifier.Entries[2].Rule
	badRule.Expr = withoutCounter
	badClassifier.Entries[2].Rule = &badRule
	if err := verifyPolicyProgram(p, forward, badClassifier); err == nil {
		t.Fatal("selector class rule without counter was accepted")
	}
	// Verify altering dns-guard rule fails readback.
	badGuard := forward
	badGuard.Entries = slices.Clone(forward.Entries)
	lastIdx := len(badGuard.Entries) - 1
	guardRule := *badGuard.Entries[lastIdx].Rule
	guardRule.Comment = "switchyard:roles:dns-guard:99"
	badGuard.Entries[lastIdx].Rule = &guardRule
	if err := verifyPolicyProgram(p, badGuard, classifier); err == nil {
		t.Fatal("altered dns-guard rule was accepted")
	}
}
