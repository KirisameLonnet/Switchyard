//go:build linux && switchyard_isolated_test

package openwrt

import (
	"encoding/json"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

// TestIsolatedFW4SelectorFragment proves the fw4 text fragment installs every
// approved candidate plus one verdict-map element, and that the documented
// switch replaces only that element.
func TestIsolatedFW4SelectorFragment(t *testing.T) {
	parent := os.Getenv("SWITCHYARD_ISOLATED_PARENT_NET")
	if parent == "" {
		t.Skip("requires an isolated network namespace")
	}
	namespace, err := os.Readlink("/proc/self/ns/net")
	if os.Geteuid() != 0 || err != nil || namespace == parent {
		t.Fatal("expected an isolated network namespace")
	}
	command := func(input, name string, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), name, args...)
		cmd.Stdin = strings.NewReader(input)
		raw, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v: %s (%v)", name, args, raw, err)
		}
		return string(raw)
	}
	if strings.TrimSpace(command("", "nft", "list", "ruleset")) != "" {
		t.Fatal("expected an empty isolated nftables ruleset")
	}
	group := domain.LinuxSelectorGroup{ID: "0123456789abcdef", Family: domain.PathIPv4, Initial: 1,
		Candidates: []domain.LinuxSelectorCandidate{
			{Position: 0, EgressID: "direct", LeaseID: "direct", Interface: "wan", Gateway: netip.MustParseAddr("198.51.100.1"), Mark: 0x01000000, Mask: 0xff000000, Table: 4001},
			{Position: 1, EgressID: "proxy", LeaseID: "proxy", Interface: "tun0", Gateway: netip.MustParseAddr("172.19.0.2"), Mark: 0x02000000, Mask: 0xff000000, Table: 4002},
		}}
	fragment, err := compiler.LinuxSelectorText(group, "fw4")
	if err != nil {
		t.Fatal(err)
	}
	command("table inet fw4 {\n"+string(fragment)+"}\n", "nft", "-f", "-")
	live := command("", "nft", "-j", "list", "map", "inet", "fw4", compiler.LinuxSelectorMapName(group.ID))
	if !strings.Contains(live, compiler.LinuxSelectorChainName(group.ID, 1)) ||
		strings.Contains(live, compiler.LinuxSelectorChainName(group.ID, 0)) {
		t.Fatalf("the installed element does not name exactly the initial candidate: %s", live)
	}
	for _, candidate := range group.Candidates {
		chain := command("", "nft", "-j", "list", "chain", "inet", "fw4", compiler.LinuxSelectorChainName(group.ID, candidate.Position))
		var live struct {
			Nftables []struct {
				Rule *struct {
					Expr []map[string]any `json:"expr"`
				} `json:"rule"`
			} `json:"nftables"`
		}
		if json.Unmarshal([]byte(chain), &live) != nil {
			t.Fatalf("candidate %d readback is malformed", candidate.Position)
		}
		var setsMark, pinsNew bool
		for _, entry := range live.Nftables {
			if entry.Rule == nil {
				continue
			}
			for _, expression := range entry.Rule.Expr {
				raw, _ := json.Marshal(expression)
				setsMark = setsMark || (strings.Contains(string(raw), `"mangle"`) && strings.Contains(string(raw), `"mark"`) &&
					!strings.Contains(string(raw), `"ct"`))
				pinsNew = pinsNew || strings.Contains(string(raw), `"ct"`) && strings.Contains(string(raw), `"state"`)
			}
		}
		if !setsMark || !pinsNew {
			t.Fatalf("candidate %d is not installed with its mark and conntrack pin: %s", candidate.Position, chain)
		}
	}
	switched, err := compiler.LinuxSelectorSwitchText(group, 0)
	if err != nil {
		t.Fatal(err)
	}
	command(string(switched), "nft", "-f", "-")
	live = command("", "nft", "-j", "list", "map", "inet", "fw4", compiler.LinuxSelectorMapName(group.ID))
	if !strings.Contains(live, compiler.LinuxSelectorChainName(group.ID, 0)) ||
		strings.Contains(live, compiler.LinuxSelectorChainName(group.ID, 1)) {
		t.Fatalf("the fw4 switch did not replace exactly one element: %s", live)
	}
}
