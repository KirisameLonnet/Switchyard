//go:build linux && switchyard_isolated_test

package linuxnft

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"reflect"
	"testing"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func TestIsolatedWireGuardIntervalGuard(t *testing.T) {
	if os.Getenv("SWY_WG_INTERVAL_NATIVE") != "1" {
		t.Skip("requires the isolated Alpine WireGuard fixture")
	}
	links, err := os.ReadDir("/sys/class/net")
	var names []string
	for _, link := range links {
		names = append(names, link.Name())
	}
	if err != nil || os.Geteuid() != 0 || !reflect.DeepEqual(names, []string{"edge-in", "lo", "swy-private", "transit-a"}) {
		t.Fatalf("wrong isolated forwarding namespace: %v, %v", names, err)
	}
	const table, chain = "wg_interval_probe", "guard"
	nft, err := exec.LookPath("nft")
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	base := []byte(`add table inet wg_interval_probe
add chain inet wg_interval_probe guard { type filter hook forward priority 0; policy accept; }
`)
	if _, err := runNFT(ctx, nft, base, "-f", "-"); err != nil {
		t.Fatal(err)
	}
	conn, err := openNFT(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	generation, err := readGeneration(conn)
	if err != nil {
		t.Fatal(err)
	}
	start, flush, err := replaceChainMessages(generation, table, chain)
	if err != nil {
		t.Fatal(err)
	}
	batch := []netlink.Message{start, flush}
	for _, family := range []byte{unix.NFPROTO_IPV4, unix.NFPROTO_IPV6} {
		rule, err := encodeRule(table, chain, func(list *netlink.AttributeEncoder) error {
			metaCompare(list, unix.NFT_META_IIFNAME, []byte("edge-in\x00"))
			metaCompare(list, unix.NFT_META_OIFNAME, []byte("swy-private\x00"))
			metaCompare(list, unix.NFT_META_NFPROTO, []byte{family})
			compareDynamicNextHop(list, family == unix.NFPROTO_IPV4)
			const acceptVerdict = 1 // NF_ACCEPT from Linux UAPI linux/netfilter.h.
			appendVerdict(list, acceptVerdict)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		batch = append(batch, appendRuleMessage(rule))
	}
	drop, err := encodeRule(table, chain, func(list *netlink.AttributeEncoder) error {
		metaCompare(list, unix.NFT_META_IIFNAME, []byte("edge-in\x00"))
		appendVerdict(list, dropVerdict)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	batch = append(batch, appendRuleMessage(drop), batchBoundary(unix.NFNL_MSG_BATCH_END, nil))
	readGuard := func() []byte {
		t.Helper()
		raw, err := runNFT(ctx, nft, nil, "-j", "--", "list", "chain", "inet", table, chain)
		if err != nil {
			t.Fatalf("could not read the actual nft chain: %v", err)
		}
		return raw
	}
	before := readGuard()
	if err := validateNFTBatch(conn, batch); err != nil {
		t.Fatalf("kernel could not validate the exact dynamic rules without committing: %v", err)
	}
	checkUnmodified := func() {
		t.Helper()
		if next, err := readGeneration(conn); err != nil || next != generation || !bytes.Equal(before, readGuard()) {
			t.Fatalf("validation-only batch changed the generation or live chain: %d -> %d (%v)", generation, next, err)
		}
	}
	checkUnmodified()
	bogus, err := encodeRule(table, chain, func(list *netlink.AttributeEncoder) error {
		addExpression(list, "swy-probe-missing", func(_ *netlink.AttributeEncoder) error { return nil })
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	invalid := append(append([]netlink.Message{}, batch[:len(batch)-1]...), appendRuleMessage(bogus), batch[len(batch)-1])
	invalidProbe, err := openNFT(ctx)
	if err != nil {
		t.Fatal(err)
	}
	invalidErr := validateNFTBatch(invalidProbe, invalid)
	invalidProbe.Close()
	if invalidErr == nil {
		t.Fatal("kernel validation-only batch accepted an unknown expression")
	}
	checkUnmodified()
	t.Log("kernel validation without a commit accepted both dynamic rules, rejected an unknown expression, and preserved the live generation")
	if err := sendBatch(conn, batch); err != nil {
		t.Fatalf("kernel did not accept two-register next-hop comparison: %v", err)
	}
	raw := readGuard()
	rules, err := readRoutedRules(raw)
	if err != nil || len(rules) != 3 {
		t.Fatalf("unexpected native readback: %v", err)
	}
	t.Logf("native interval guard JSON: %s", raw)
	check := []any{map[string]any{"flush": map[string]any{
		"chain": map[string]string{"family": "inet", "table": table, "name": chain},
	}}}
	for _, rule := range rules {
		check = append(check, map[string]any{"add": map[string]any{"rule": map[string]any{
			"family": rule.Family, "table": rule.Table, "chain": rule.Chain, "expr": rule.Expr,
		}}})
	}
	data, err := json.Marshal(map[string]any{"nftables": check})
	if err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(ctx, nft, "-j", "--check", "-f", "-")
	command.Stdin = bytes.NewReader(data)
	if output, err := command.CombinedOutput(); err != nil {
		t.Logf("nft JSON check refused the kernel's dynamic bitwise readback: %v (%s)", err, bytes.TrimSpace(output))
	} else {
		t.Log("nft JSON check accepted both dynamic next-hop rules without applying them")
	}
	after, err := readGeneration(conn)
	if err != nil || after != generation+1 {
		t.Fatalf("nft --check wrote a generation or kernel did not commit the probe: %d -> %d (%v)", generation, after, err)
	}
}
