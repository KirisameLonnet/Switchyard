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

// TestIsolatedOpenWrtLocalPolicy proves the fw4 text fragment for local
// traffic installs a hooked OUTPUT chain with the shared selector groups, that
// probe-marked and underlay traffic return before any class matches, and that
// one element switch moves the local direction without rewriting the chain.
func TestIsolatedOpenWrtLocalPolicy(t *testing.T) {
	if os.Getenv("SWITCHYARD_OPENWRT_LOCAL_WORK") == "" {
		t.Skip("run internal/integration/linux/test_openwrt_local_policy_isolated.sh")
	}
	if os.Geteuid() != 0 {
		t.Fatal("isolated mapped root required")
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
	uid := uint32(os.Geteuid())
	routing := domain.LinuxRoutedProgram{}
	local, err := compiler.ResolveLinuxLocalPolicy(domain.LinuxLocalPolicy{ProbeMark: 0x5eed,
		UnderlayPrefixes: []netip.Prefix{netip.MustParsePrefix("82.139.215.229/32")},
		Classes: []domain.LinuxLocalPolicyClass{{
			ID: "resolver", Family: domain.PathIPv4,
			Destinations: []netip.Prefix{netip.MustParsePrefix("9.9.9.9/32")},
			Protocols:    []uint8{17}, DestinationPorts: []domain.PortRange{{First: 53, Last: 53}},
			SocketOwnerUID: &uid, Egresses: []string{"tun-a", "tun-b"}}}}, openWrtLocalEgresses())
	if err != nil {
		t.Fatal(err)
	}
	// The routed program publishes exactly the groups the local classes derived,
	// which is how the real compiler shares one selector across directions.
	routing.Selectors = local.Selectors
	if !compiler.LocalPolicyMatchesRouting(&local, routing) {
		t.Fatal("resolved local policy does not match the routed selector groups")
	}
	fragment, err := compiler.RenderOpenWrtLocalPolicy(local, "local-lease")
	if err != nil {
		t.Fatal(err)
	}
	command("table inet fw4 {\n"+string(fragment)+"}\n", "nft", "-f", "-")
	live := command("", "nft", "-j", "list", "chain", "inet", "fw4", "swy_local-lease_local")
	var dump struct {
		Nftables []struct {
			Chain *struct {
				Type, Hook, Policy string
				Prio               *int `json:"prio"`
			} `json:"chain"`
			Rule *struct {
				Comment string
			} `json:"rule"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(live), &dump); err != nil {
		t.Fatal(err)
	}
	var hooked bool
	var comments []string
	for _, entry := range dump.Nftables {
		if entry.Chain != nil && entry.Chain.Type == "filter" && entry.Chain.Hook == "output" && entry.Chain.Prio != nil && *entry.Chain.Prio == -150 {
			hooked = true
		}
		if entry.Rule != nil {
			comments = append(comments, entry.Rule.Comment)
		}
	}
	if !hooked {
		t.Fatal("local classifier is not a hooked OUTPUT chain")
	}
	// The probe and underlay exclusions must be the first two rules, before
	// any class jump, so they win regardless of the selected position.
	if len(comments) < 3 || comments[0] != "switchyard:local-lease:local-probe" ||
		comments[1] != "switchyard:local-lease:local-underlay:0" {
		t.Fatalf("local exclusions are not first: %v", comments)
	}
	// The shared selector group installed by the same fragment must exist.
	if group := routing.Selectors[0]; !strings.Contains(
		command("", "nft", "-j", "list", "map", "inet", "fw4", compiler.LinuxSelectorMapName(group.ID)),
		compiler.LinuxSelectorChainName(group.ID, group.Initial)) {
		t.Fatal("shared selector element does not name the initial candidate")
	}
	before := command("", "nft", "-j", "list", "chain", "inet", "fw4", "swy_local-lease_local")
	// Rules are ordered so exclusions win regardless of the selected element.
	raw := strings.Join(comments, "\n")
	if strings.Index(raw, "local-probe") > strings.Index(raw, "local:0") || strings.Index(raw, "local-underlay:0") > strings.Index(raw, "local:0") {
		t.Fatalf("a class rule precedes an exclusion: %v", comments)
	}
	// One atomic element switch is the entire state change; the OUTPUT chain
	// byte-identical afterwards.
	command(compilerMustSwitch(t, routing.Selectors[0], 1), "nft", "-f", "-")
	if after := command("", "nft", "-j", "list", "chain", "inet", "fw4", "swy_local-lease_local"); after != before {
		t.Fatal("selector switch rewrote the local OUTPUT chain")
	}
	if !strings.Contains(command("", "nft", "-j", "list", "map", "inet", "fw4", compiler.LinuxSelectorMapName(routing.Selectors[0].ID)),
		compiler.LinuxSelectorChainName(routing.Selectors[0].ID, 1)) {
		t.Fatal("switch did not move the shared element to candidate 1")
	}
}

func compilerMustSwitch(t *testing.T, group domain.LinuxSelectorGroup, position domain.SelectorPosition) string {
	t.Helper()
	text, err := compiler.LinuxSelectorSwitchText(group, position)
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

func openWrtLocalEgresses() []compiler.LinuxLocalEgress {
	return []compiler.LinuxLocalEgress{
		{ID: "tun-a", LeaseID: "routed-a", Interface: "tunA", Gateway: netip.MustParseAddr("198.51.100.1"), Mark: 0x01000000, Mask: 0xff000000, Table: 4001},
		{ID: "tun-b", LeaseID: "routed-b", Interface: "tunB", Gateway: netip.MustParseAddr("203.0.113.1"), Mark: 0x02000000, Mask: 0xff000000, Table: 4002},
	}
}
