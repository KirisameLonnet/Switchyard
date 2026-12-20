//go:build linux && switchyard_isolated_test

package openwrt

import (
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func TestIsolatedOpenWrtPolicySelectorRuntime(t *testing.T) {
	parent := os.Getenv("SWITCHYARD_ISOLATED_PARENT_NET")
	if parent == "" {
		t.Skip("requires an isolated user and network namespace")
	}
	nft := isolatedNFT(t)
	run := func(input string, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), nft, args...)
		cmd.Stdin = strings.NewReader(input)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("nft %v: %v\n%s", args, err, out)
		}
	}
	group := domain.LinuxSelectorGroup{
		ID: "0123456789abcdef", Family: domain.PathIPv4, Initial: 0,
		Candidates: []domain.LinuxSelectorCandidate{
			{Position: 0, EgressID: "tun1", Interface: "tun1", DeviceRoute: true, Mark: 0x01000000, Mask: 0xff000000, Table: 10001},
			{Position: 1, EgressID: "tun2", Interface: "tun2", DeviceRoute: true, Mark: 0x02000000, Mask: 0xff000000, Table: 10002},
		},
	}
	fragment, err := compiler.LinuxSelectorText(group, "fw4")
	if err != nil {
		t.Fatal(err)
	}
	run("table inet fw4 {\n"+string(fragment)+"}\n", "-f", "-")
	program := domain.LinuxRoutedProgram{
		Prerouting: domain.LinuxRouteChain{Table: "fw4"},
		Selectors:  []domain.LinuxSelectorGroup{group},
	}

	pos, present, err := ReadPolicySelector(t.Context(), nft, program, group.ID)
	if err != nil || !present || pos != 0 {
		t.Fatalf("initial selector read: pos=%d present=%v err=%v", pos, present, err)
	}
	entries, ok := compiler.LinuxSelectorElement(group, 1, "fw4")
	if !ok {
		t.Fatal("missing selector switch elements")
	}
	switchBatch, err := encodeSelectorBatch(entries)
	if err != nil {
		t.Fatal(err)
	}
	if err := applyPolicySelectorBatch(t.Context(), nft, switchBatch); err != nil {
		t.Fatalf("switch batch: %v", err)
	}
	if err := verifyPolicySelector(t.Context(), nft, program, group, 1); err != nil {
		t.Fatalf("verify switched selector: %v", err)
	}
	if err := verifyPolicySelector(t.Context(), nft, program, group, 0); err != ErrPolicySelectorDrift {
		t.Fatalf("expected drift when verifying old position, got %v", err)
	}
	deleteBatch, err := json.Marshal(selectorBatch{Nftables: []map[string]any{{
		"delete": map[string]any{"element": map[string]any{
			"family": "inet", "table": "fw4", "name": compiler.LinuxSelectorMapName(group.ID),
			"elem": []any{compiler.LinuxSelectorKey},
		}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := applyPolicySelectorBatch(t.Context(), nft, deleteBatch); err != nil {
		t.Fatalf("block batch: %v", err)
	}
	if err := verifyPolicySelectorEmpty(t.Context(), nft, program, group); err != nil {
		t.Fatalf("verify empty selector: %v", err)
	}
	if pos, present, err := ReadPolicySelector(t.Context(), nft, program, group.ID); err != nil || present || pos != 0 {
		t.Fatalf("expected empty selector read, got pos=%d present=%v err=%v", pos, present, err)
	}
	restoreBatch, err := encodeSelectorBatch([]any{entries[1]})
	if err != nil {
		t.Fatal(err)
	}
	if err := applyPolicySelectorBatch(t.Context(), nft, restoreBatch); err != nil {
		t.Fatalf("restore batch: %v", err)
	}
	if err := verifyPolicySelector(t.Context(), nft, program, group, 1); err != nil {
		t.Fatalf("verify restored selector: %v", err)
	}
}
