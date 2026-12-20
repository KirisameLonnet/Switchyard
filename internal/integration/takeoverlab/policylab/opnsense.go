package main

import (
	"fmt"
	"net/netip"
	"os"
	"strings"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

// The OPNsense replica node has two reachable exits: the LXC 110 gateway on the
// LAN (traffic leaves through its tunnel) and the WAN default gateway. The
// policy's four exit keys map onto them; the identities are what the echo
// services behind each answer.
var opnsenseExit = map[string]string{"chn": "wan", "steam": "lxc", "apple": "wan", "default": "lxc"}

var opnsenseIdentity = map[string]string{"wan": "upstream-wan", "lxc": "lxc110-tun1"}

func opnsenseTargets() []probeTarget {
	targets := probeTargets()
	for i := range targets {
		key := keyForTarget(targets[i].Name)
		targets[i].Expected = opnsenseIdentity[opnsenseExit[key]]
	}
	return targets
}

// keyForTarget maps a probe name to the exit key of the list it belongs to.
func keyForTarget(name string) string {
	switch name {
	case "chnroutes":
		return "chn"
	case "steam-overlaps-chnroutes", "steam", "ak":
		return "steam"
	case "apple", "stun":
		return "apple"
	}
	return "default"
}

// renderOPNsense compiles one list version with the production OPNsense policy
// compiler and returns the PF text it would have the node load: table
// declarations followed by the ordered route-to rules.
func renderOPNsense(version string, sizes listSizes, source string) (text []byte, rules, tables, members int, err error) {
	program, err := opnsenseProgram(version, sizes, source)
	if err != nil {
		return nil, 0, 0, 0, err
	}
	return renderOPNsenseProgram(program)
}

// opnsenseProgram compiles one list version with the production compiler.
func opnsenseProgram(version string, sizes listSizes, source string) (domain.OPNsensePolicyProgram, error) {
	var empty domain.OPNsensePolicyProgram
	lists, err := buildLists(version, sizes)
	if err != nil {
		return empty, err
	}
	if source == "" {
		source = "10.30.0.50/32"
	}
	sourcePrefix, err := netip.ParsePrefix(source)
	if err != nil {
		return empty, err
	}
	scope := labScope()
	scope.InternalDestinations = []netip.Prefix{}
	model := domain.OPNsensePolicyModel{TenantID: labTenant, NodeID: labNode, NamespaceID: labNS,
		SystemVersion: domain.OPNsenseScopedRuleVersion,
		Lease:         domain.OPNsensePolicyLease{ID: "clients", AnchorUUID: "12345678-1234-5678-9234-123456789abc", Sequence: 10000},
		Scope:         scope,
		Sources:       []domain.OPNsensePolicySource{{SubjectID: "company-client", InterfaceKey: "lan", Device: "vtnet1", Source: sourcePrefix}},
		Egresses: []domain.OPNsensePolicyEgress{
			{ID: "lxc", Gateway: domain.OPNsenseGateway{Name: "LXC110_GW", InterfaceKey: "lan", Device: "vtnet1", NextHop: netip.MustParseAddr("10.30.0.10")}, MinimumMTU: 1500},
			{ID: "wan", Gateway: domain.OPNsenseGateway{Name: "WAN_GW", InterfaceKey: "wan", Device: "vtnet0", NextHop: netip.MustParseAddr("198.18.30.3")}, MinimumMTU: 1500},
		}}
	def := domain.Action{Kind: domain.ActionRoute, Egress: opnsenseExit["default"]}
	policy := domain.Policy{Default: &def}
	for i, l := range lists {
		policy.Rules = append(policy.Rules, domain.Rule{ID: l.Name, Order: int64(i + 1),
			Match:  domain.Match{Destinations: l.Prefixes},
			Action: domain.Action{Kind: domain.ActionRoute, Egress: opnsenseExit[l.Exit]}})
	}
	return compiler.CompileOPNsensePolicyProgram(labTenant, policy, model)
}

func renderOPNsenseProgram(program domain.OPNsensePolicyProgram) (text []byte, rules, tables, members int, err error) {
	text = compiler.RenderOPNsensePolicy(program)
	if len(text) == 0 {
		return nil, 0, 0, 0, fmt.Errorf("the compiler rendered no PF text")
	}
	for _, line := range strings.Split(string(text), "\n") {
		if strings.HasPrefix(line, "pass ") || strings.HasPrefix(line, "block ") {
			rules++
		}
	}
	for _, table := range compiler.OPNsensePolicyTables(program) {
		tables++
		members += len(table.Members)
	}
	return text, rules, tables, members, nil
}

func opnsenseRender(f map[string]string) error {
	sizes, err := parseSizes(f)
	if err != nil {
		return err
	}
	text, rules, tables, members, err := renderOPNsense(defaultFlag(f, "version", "a"), sizes, f["opnsense-source"])
	if err != nil {
		return err
	}
	if path := f["out"]; path != "" {
		if err := os.WriteFile(path, text, 0o600); err != nil {
			return err
		}
	}
	fmt.Printf("version=%s rules=%d tables=%d tableMembers=%d bytes=%d\n", defaultFlag(f, "version", "a"), rules, tables, members, len(text))
	return nil
}
