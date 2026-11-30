package compiler

import (
	"encoding/json"
	"unicode"

	"switchyard/internal/domain"
)

// RenderLinuxBlockNFT builds an nftables JSON transaction targeting exactly
// the leased chain. It does not inspect the live hook or apply commands.
func RenderLinuxBlockNFT(program domain.LinuxBlockProgram) ([]byte, error) {
	if !validNFTName(program.Table) || !validNFTName(program.Chain) {
		return nil, CompileDiagnostic{Code: "ownership-conflict", NodeID: program.NodeID, Field: "capabilities.nodes", Details: "invalid native nftables lease name"}
	}
	rules, err := LinuxBlockRules(program)
	if err != nil {
		return nil, err
	}
	commands := make([]any, 0, 1+len(rules))
	commands = append(commands, map[string]any{"flush": map[string]any{"chain": map[string]string{
		"family": "inet", "table": program.Table, "name": program.Chain,
	}}})
	for _, rule := range rules {
		block := rule.Source
		protocol := "ip6"
		if block.Source.Addr().Is4() {
			protocol = "ip"
		}
		expressions := []any{
			map[string]any{"match": map[string]any{
				"op": "==", "left": map[string]any{"meta": map[string]string{"key": "iifname"}}, "right": block.Interface,
			}},
			map[string]any{"match": map[string]any{
				"op": "==", "left": map[string]any{"payload": map[string]string{"protocol": protocol, "field": "saddr"}},
				"right": map[string]any{"prefix": map[string]any{"addr": block.Source.Addr().String(), "len": block.Source.Bits()}},
			}},
		}
		if rule.Destination.IsValid() {
			expressions = append(expressions, map[string]any{"match": map[string]any{"op": "==", "left": map[string]any{"payload": map[string]string{"protocol": protocol, "field": "daddr"}}, "right": map[string]any{"prefix": map[string]any{"addr": rule.Destination.Addr().String(), "len": rule.Destination.Bits()}}}})
		}
		verdict := "drop"
		if rule.Return {
			verdict = "return"
		}
		expressions = append(expressions, map[string]any{verdict: nil})
		commands = append(commands, map[string]any{"add": map[string]any{"rule": map[string]any{
			"family": "inet", "table": program.Table, "chain": program.Chain, "expr": expressions,
		}}})
	}
	return json.Marshal(struct {
		Nftables []any `json:"nftables"`
	}{commands})
}

func validNFTName(value string) bool {
	if !validPlanID(value) || len(value) > 255 {
		return false
	}
	for _, c := range value {
		if c > unicode.MaxASCII || (!unicode.IsLetter(c) && !unicode.IsDigit(c) && c != '_' && c != '-' && c != '.') {
			return false
		}
	}
	return true
}
