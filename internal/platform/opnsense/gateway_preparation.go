package opnsense

import (
	"fmt"
	"slices"
	"strings"

	"switchyard/internal/domain"
)

const maxScopedGateways = 128

type gatewayChange struct {
	UUID         string `json:"uuid"`
	Lease        string `json:"lease"`
	Digest       string `json:"digest"`
	Previous     string `json:"previous"`
	Next         string `json:"next"`
	OutInterface string `json:"outInterface"`
	NextHop      string `json:"nextHop"`
}

// candidateGatewayRules preserves the vendor-generated configuration except
// for one route-to clause on each checked UUID. Unknown renderings are refused.
func candidateGatewayRules(original []byte, rules []domain.OPNsenseRuleEvidence) ([]byte, bool) {
	lines := strings.Split(string(original), "\n")
	indices := make(map[string]int, len(rules))
	for i, rule := range rules {
		indices[`label "`+rule.Rule.UUID+`"`] = i
	}
	seen := make([]bool, len(rules))
	for pos, line := range lines {
		body, _, _ := strings.Cut(line, " # ")
		_, suffix, labeled := strings.Cut(body, ` label "`)
		if !labeled {
			continue
		}
		end := strings.IndexByte(suffix, '"')
		if end < 0 {
			return nil, false
		}
		index, belongs := indices[`label "`+suffix[:end+1]]
		if !belongs {
			continue
		}
		rule := rules[index].Rule
		current := vendorGatewayClause(rule.CurrentGateway, rule.Family)
		target := vendorGatewayClause(rule.TargetGateway, rule.Family)
		if seen[index] || !matchesVendorGatewayRule(body, rule, current) {
			return nil, false
		}
		lines[pos] = strings.Replace(line, current, target, 1)
		seen[index] = true
	}
	if slices.Contains(seen, false) {
		return nil, false
	}
	return []byte(strings.Join(lines, "\n")), true
}

func vendorGatewayClause(gateway domain.OPNsenseGateway, family string) string {
	return fmt.Sprintf(" route-to ( %s %s ) %s ", gateway.Device, gateway.NextHop, family)
}

func matchesVendorGatewayRule(line string, rule domain.OPNsenseFilterRule, current string) bool {
	line = strings.TrimSpace(line)
	line = strings.Replace(line, "pass in log quick ", "pass in quick ", 1)
	expected := fmt.Sprintf(`pass in quick on %s%sproto %s from {%s} to {%s} port {%d} keep state label "%s"`,
		rule.Device, current, rule.Protocol, rule.Source, rule.Destination, rule.DestinationPort, rule.UUID)
	return line == expected
}
