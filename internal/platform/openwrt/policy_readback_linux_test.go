//go:build linux

package openwrt

import (
	"encoding/json"
	"net/netip"
	"switchyard/internal/compiler"
	"testing"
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
