//go:build linux && switchyard_isolated_test

package linuxnft

import (
	"bytes"
	"errors"
	"net/netip"
	"testing"

	"switchyard/internal/domain"
	"switchyard/internal/platform/shadowmode"
)

// TestIsolatedShadowModeRefusesNativeWrites proves that a node in shadow mode
// cannot change the kernel ruleset: the write gate refuses the batch before it
// reaches netlink, and the ruleset is byte-identical afterwards. The check-only
// path stays open so a shadow run can still validate a candidate.
func TestIsolatedShadowModeRefusesNativeWrites(t *testing.T) {
	nft := isolatedNFTCommand(t)
	nft("add table inet switchyard_shadow\nadd chain inet switchyard_shadow guard\n"+
		"add rule inet switchyard_shadow guard ip saddr 198.51.100.0/24 drop\n", "-f", "-")
	conn, err := openNFT(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	before := nft("", "-j", "list", "table", "inet", "switchyard_shadow")
	program := domain.LinuxBlockProgram{Table: "switchyard_shadow", Chain: "guard",
		Drop: []domain.LinuxForwardBlock{{SubjectID: "role", Interface: "lan",
			Source: netip.MustParsePrefix("203.0.113.7/32")}}}
	if err := shadowmode.Set(domain.ShadowModeShadow); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(shadowmode.ResetForTest)
	if err := replaceBlockChain(conn, 1, program); !errors.Is(err, shadowmode.ErrShadowWrite) {
		t.Fatalf("shadow mode did not refuse the native write: %v", err)
	}
	if after := nft("", "-j", "list", "table", "inet", "switchyard_shadow"); !bytes.Equal(before, after) {
		t.Fatal("a refused write changed the native ruleset")
	}
	// A check-only batch writes nothing, so shadow mode leaves it available for
	// candidate validation: the same add is accepted for check and still absent
	// from the kernel.
	candidate := domain.LinuxBlockProgram{Table: "switchyard_shadow", Chain: "guard",
		Drop: []domain.LinuxForwardBlock{{SubjectID: "role", Interface: "lan",
			Source: netip.MustParsePrefix("198.51.100.9/32")}}}
	current, err := readGeneration(conn)
	if err != nil {
		t.Fatal(err)
	}
	batch, err := blockBatch(current, candidate)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateNFTBatch(conn, batch); err != nil {
		t.Fatalf("shadow mode refused a check-only batch: %v", err)
	}
	if out := nft("", "-j", "list", "ruleset"); bytes.Contains(out, []byte("candidate")) {
		t.Fatal("a check-only batch installed a chain")
	}
}
