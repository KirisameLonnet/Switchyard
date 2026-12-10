//go:build linux

package linuxnft

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func selectorTestProgram() domain.LinuxRoutedProgram {
	return domain.LinuxRoutedProgram{NodeID: "node", NamespaceID: "ns", NFTVersion: "1.1.7", GuardNextHop: true,
		Prerouting: domain.LinuxRouteChain{Table: "owned", Chain: "classify", LeaseID: "classify"},
		Forwarding: domain.LinuxRouteChain{Table: "owned", Chain: "guard", LeaseID: "guard"},
		Selectors: []domain.LinuxSelectorGroup{{ID: "0123456789abcdef", Family: domain.PathIPv4, Initial: 0,
			Candidates: []domain.LinuxSelectorCandidate{
				{Position: 0, EgressID: "direct", LeaseID: "direct", Interface: "eth1", Gateway: netip.MustParseAddr("198.51.100.1"), Mark: 0x01000000, Mask: 0xff000000, Table: 4001},
				{Position: 1, EgressID: "proxy", LeaseID: "proxy", Interface: "tun0", Gateway: netip.MustParseAddr("172.19.0.2"), Mark: 0x02000000, Mask: 0xff000000, Table: 4002},
			}}}}
}

func TestSelectorStructureIsIdempotentAndInstallsInitial(t *testing.T) {
	program := selectorTestProgram()
	raw, err := selectorStructure(program, "owned", nil)
	if err != nil {
		t.Fatal(err)
	}
	group := program.Selectors[0]
	for _, want := range []string{`"chain"`, compiler.LinuxSelectorGroupName(group.ID), compiler.LinuxSelectorChainName(group.ID, 0),
		compiler.LinuxSelectorChainName(group.ID, 1), `"map"`, compiler.LinuxSelectorMapName(group.ID), `"flush"`, `"goto"`} {
		if !bytes.Contains(raw, []byte(want)) {
			t.Fatalf("structure batch lacks %q: %s", want, raw)
		}
	}
	if !bytes.Contains(raw, []byte(compiler.LinuxSelectorChainName(group.ID, group.Initial))) {
		t.Fatal("structure batch does not install the initial element")
	}
	if second, err := selectorStructure(program, "owned", nil); err != nil || !bytes.Equal(raw, second) {
		t.Fatalf("the structure batch is not deterministic: %v", err)
	}
	if _, err := selectorStructure(program, "", nil); !errors.Is(err, ErrSelector) {
		t.Fatalf("a structure batch rendered without a table: %v", err)
	}
	invalid := program
	invalid.Selectors = []domain.LinuxSelectorGroup{{ID: "0123456789abcdef", Family: domain.PathIPv4, Initial: 3,
		Candidates: group.Candidates}}
	if _, err := selectorStructure(invalid, "owned", nil); !errors.Is(err, ErrSelector) {
		t.Fatal("an out-of-range initial position was accepted")
	}
}

func TestSelectorSwitchRejectsUnapprovedPositions(t *testing.T) {
	program := selectorTestProgram()
	group := program.Selectors[0]
	raw, err := selectorSwitch(program, "owned", group.ID, 1)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"delete"`)) || !bytes.Contains(raw, []byte(compiler.LinuxSelectorChainName(group.ID, 1))) {
		t.Fatalf("the switch does not replace one element: %s", raw)
	}
	var entries struct {
		Nftables []map[string]any `json:"nftables"`
	}
	if err := json.Unmarshal(raw, &entries); err != nil || len(entries.Nftables) != 2 {
		t.Fatalf("the switch is not a single delete/add pair: %s", raw)
	}
	if _, err := selectorSwitch(program, "owned", group.ID, 4); !errors.Is(err, ErrSelector) {
		t.Fatal("an out-of-range position rendered a switch")
	}
	if _, err := selectorSwitch(program, "owned", "ffffffffffffffff", 0); !errors.Is(err, ErrSelector) {
		t.Fatal("an unknown group rendered a switch")
	}
}

// A reinstall of the same version must not reset a switch the dataplane
// already approved, or reconciliation would silently undo local failover.
func TestSelectorStructureKeepsApprovedSwitch(t *testing.T) {
	program := selectorTestProgram()
	group := program.Selectors[0]
	element := func(raw []byte) string {
		t.Helper()
		var decoded struct {
			Nftables []map[string]any `json:"nftables"`
		}
		if err := json.Unmarshal(raw, &decoded); err != nil || len(decoded.Nftables) == 0 {
			t.Fatalf("structure batch: %v", err)
		}
		add, _ := decoded.Nftables[len(decoded.Nftables)-1]["add"].(map[string]any)
		elem, _ := add["element"].(map[string]any)
		encoded, _ := json.Marshal(elem["elem"])
		return string(encoded)
	}
	raw, err := selectorStructure(program, "owned", map[string]domain.SelectorPosition{group.ID: 1})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(element(raw), compiler.LinuxSelectorChainName(group.ID, 1)) {
		t.Fatalf("the reinstall did not keep the selected position: %s", element(raw))
	}
	// A position this version did not approve falls back to its own initial.
	raw, err = selectorStructure(program, "owned", map[string]domain.SelectorPosition{group.ID: 9})
	if err != nil || !strings.Contains(element(raw), compiler.LinuxSelectorChainName(group.ID, group.Initial)) {
		t.Fatalf("an unapproved retained position was published: %v %s", err, element(raw))
	}
}

func TestSelectorElementPositionMapsApprovedTargets(t *testing.T) {
	group := selectorTestProgram().Selectors[0]
	live := `{"nftables":[{"map":{"elem":[[0,{"goto":{"target":"` + compiler.LinuxSelectorChainName(group.ID, 1) + `"}}]]}}]}`
	if position, found, err := selectorElementPosition(group, []byte(live)); err != nil || !found || position != 1 {
		t.Fatalf("installed position: %d %v %v", position, found, err)
	}
	if _, found, err := selectorElementPosition(group, []byte(`{"nftables":[{"map":{"elem":[]}}]}`)); err != nil || found {
		t.Fatalf("an empty map reported a position: %v %v", found, err)
	}
	foreign := `{"nftables":[{"map":{"elem":[[0,{"goto":{"target":"swy_c_0123456789abcdef_7"}}]]}}]}`
	if _, _, err := selectorElementPosition(group, []byte(foreign)); !errors.Is(err, ErrDrift) {
		t.Fatal("a target outside the group was accepted")
	}
}

func TestSelectorElementTargetReadsOnlyTheConstantKey(t *testing.T) {
	live := `{"nftables":[{"map":{"family":"inet","name":"sel","table":"t","type":"mark","handle":4,"map":"verdict","elem":[[0,{"goto":{"target":"swy_c_0123456789abcdef_1"}}]]}}]}`
	target, err := selectorElementTarget([]byte(live))
	if err != nil || target != "swy_c_0123456789abcdef_1" {
		t.Fatalf("element target: %q %v", target, err)
	}
	for _, invalid := range []string{
		`{"nftables":[{"map":{"elem":[]}}]}`,
		`{"nftables":[{"map":{"elem":[[1,{"goto":{"target":"x"}}]]}}]}`,
		`{"nftables":[{"map":{"elem":[[0,{"goto":{"target":"a"}}],[0,{"goto":{"target":"b"}}]]}}]}`,
		`{"nftables":[{"map":{"elem":[[0,{"jump":{"target":"a"}}]]}}]}`,
	} {
		if _, err := selectorElementTarget([]byte(invalid)); err == nil {
			t.Fatalf("invalid readback accepted: %s", invalid)
		}
	}
}
