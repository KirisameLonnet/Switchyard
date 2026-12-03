package inventory

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func localRuleOrder() LinuxRuleByteOrder { return LinuxRuleByteOrder(hostLinuxLinkByteOrder()) }

func TestLinuxRuleRetainsNativeSourcePrefix(t *testing.T) {
	data := ruleBody(t, unix.AF_INET, unix.FR_ACT_TO_TBL, 204, ruleAttr(unix.FRA_PRIORITY, 96), netlink.Attribute{Type: unix.FRA_SRC, Data: []byte{10, 64, 10, 15}})
	data[2] = 32
	rows, err := DecodeLinuxRuleMessages(localRuleOrder(), [][]byte{data})
	if err != nil || len(rows) != 1 || rows[0].Unsupported || rows[0].Selector != "address" || rows[0].SourcePrefix != netip.MustParsePrefix("10.64.10.15/32") {
		t.Fatalf("native source route lost: %+v %v", rows, err)
	}
	// Inversion changes the meaning of the whole selector and remains explicit.
	inverted := bytes.Clone(data)
	binary.NativeEndian.PutUint32(inverted[8:12], unix.FIB_RULE_INVERT)
	rows, err = DecodeLinuxRuleMessages(localRuleOrder(), [][]byte{inverted})
	if err != nil || !rows[0].Unsupported {
		t.Fatal("inverted source rule was treated as ordinary source matching")
	}
}
func ruleAttr(typ uint16, n uint32) netlink.Attribute {
	b := make([]byte, 4)
	binary.NativeEndian.PutUint32(b, n)
	return netlink.Attribute{Type: typ, Data: b}
}
func ruleBody(t *testing.T, family, action, table byte, attrs ...netlink.Attribute) []byte {
	t.Helper()
	b := make([]byte, linuxRuleHeaderBytes)
	b[0] = family
	b[4] = table
	b[7] = action
	a, err := netlink.MarshalAttributes(attrs)
	if err != nil {
		t.Fatal(err)
	}
	return append(b, a...)
}
func TestLinuxRuleFixedABI(t *testing.T) {
	if localRuleOrder() != LinuxRuleLittleEndian {
		t.Skip("golden is little endian")
	}
	data, err := hex.DecodeString("020000006400000100000000080006006400000008000a001000000008001000f0000000")
	if err != nil {
		t.Fatal(err)
	}
	original := bytes.Clone(data)
	got, err := DecodeLinuxRuleMessages(LinuxRuleLittleEndian, [][]byte{data})
	if err != nil || len(got) != 1 {
		t.Fatalf("decode: %v", err)
	}
	r := got[0]
	if r.Family != "ipv4" || r.Priority == nil || *r.Priority != 100 || r.Selector != "mark" || r.MarkValue == nil || *r.MarkValue != 0x10 || r.MarkMask == nil || *r.MarkMask != 0xf0 || r.Action != "lookup" || r.Table == nil || *r.Table != 100 || r.Unsupported || len(r.Diagnostics) != 0 {
		t.Fatalf("unexpected rule: %+v", r)
	}
	if !bytes.Equal(data, original) {
		t.Fatal("input modified")
	}
	data[0] = 0
	if r.Family != "ipv4" {
		t.Fatal("result aliases input")
	}
}

// Fixed little-endian fib_rule_hdr and attributes matching the ABI form used
// by rule dumps; this is synthetic, not a host capture.
func TestLinuxRuleKernelDumpEncoding(t *testing.T) {
	if localRuleOrder() != LinuxRuleLittleEndian {
		t.Skip("golden is little endian")
	}
	data, err := hex.DecodeString("02000000fc0000010000000008000600fd7f000008000f000001000008000e00ffffffff0500150004000000")
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeLinuxRuleMessages(LinuxRuleLittleEndian, [][]byte{data})
	if err != nil || len(got) != 1 {
		t.Fatalf("decode: %v", err)
	}
	r := got[0]
	if r.Unsupported || r.Family != "ipv4" || r.Priority == nil || *r.Priority != 32765 || r.Table == nil || *r.Table != 256 || r.Selector != "any" || r.Action != "lookup" || r.Protocol == nil || *r.Protocol != 4 {
		t.Fatalf("unexpected rule: %+v", r)
	}
}
func TestLinuxRuleSupportedAndOrder(t *testing.T) {
	p := ruleAttr(unix.FRA_PRIORITY, 0)
	first := ruleBody(t, unix.AF_INET6, unix.FR_ACT_TO_TBL, 0, p, ruleAttr(unix.FRA_TABLE, 300))
	second := ruleBody(t, unix.AF_INET6, unix.FR_ACT_UNREACHABLE, 0, p, ruleAttr(unix.FRA_FWMARK, 0x10), ruleAttr(unix.FRA_FWMASK, 0xf0))
	third := ruleBody(t, unix.AF_INET, unix.FR_ACT_PROHIBIT, 0, ruleAttr(unix.FRA_PRIORITY, 99))
	got, err := DecodeLinuxRuleMessages(localRuleOrder(), [][]byte{first, second, third})
	if err != nil || len(got) != 3 {
		t.Fatalf("decode %v", err)
	}
	if got[0].Unsupported || got[0].Priority == nil || *got[0].Priority != 0 || got[0].Selector != "any" || got[0].Table == nil || *got[0].Table != 300 || got[0].Family != "ipv6" {
		t.Fatalf("first %+v", got[0])
	}
	if got[1].Unsupported || got[1].Priority == nil || *got[1].Priority != 0 || got[1].Action != "unreachable" || got[1].Selector != "mark" || got[1].Table != nil {
		t.Fatalf("second %+v", got[1])
	}
	if got[2].Unsupported || got[2].Action != "prohibit" {
		t.Fatalf("third %+v", got[2])
	}
	reverse, err := DecodeLinuxRuleMessages(localRuleOrder(), [][]byte{second, first})
	if err != nil || !reflect.DeepEqual(reverse, []LinuxRuleObservation{got[1], got[0]}) {
		t.Fatal("rule order changed")
	}
}

func TestLinuxRuleExactIngressLookup(t *testing.T) {
	priority := ruleAttr(unix.FRA_PRIORITY, 120)
	ingress := netlink.Attribute{Type: unix.FRA_IIFNAME, Data: []byte("tun2\x00")}
	rule := ruleBody(t, unix.AF_INET, unix.FR_ACT_TO_TBL, 102, priority, ingress)
	inverted := bytes.Clone(rule)
	binary.NativeEndian.PutUint32(inverted[8:12], 2) // FIB_RULE_INVERT
	unterminated := netlink.Attribute{Type: unix.FRA_IIFNAME, Data: []byte("tun2")}
	rules, err := DecodeLinuxRuleMessages(localRuleOrder(), [][]byte{
		rule, inverted,
		ruleBody(t, unix.AF_INET, unix.FR_ACT_TO_TBL, 102, priority, unterminated),
		ruleBody(t, unix.AF_INET, unix.FR_ACT_TO_TBL, 102, priority, ingress, ingress),
		ruleBody(t, unix.AF_INET, unix.FR_ACT_TO_TBL, 102, priority, ingress, ruleAttr(unix.FRA_FWMARK, 16), ruleAttr(unix.FRA_FWMASK, 255)),
	})
	if err != nil || len(rules) != 5 {
		t.Fatalf("decode failed: %v", err)
	}
	if !rules[0].IsIngressLookup() || !rules[0].ExcludesIngress("wg2") ||
		rules[0].ExcludesIngress("tun2") || rules[0].ExcludesIngress("") {
		t.Fatalf("wrong ingress scope: %+v", rules[0])
	}
	for _, r := range rules[1:] {
		if !r.Unsupported || r.ExcludesIngress("wg2") {
			t.Fatalf("ambiguous ingress rule was treated as disjoint: %+v", r)
		}
	}
}
func TestLinuxRuleUnknownSemantics(t *testing.T) {
	p := ruleAttr(unix.FRA_PRIORITY, 100)
	mark := ruleAttr(unix.FRA_FWMARK, 16)
	mask := ruleAttr(unix.FRA_FWMASK, 240)
	for _, tc := range []struct {
		name string
		data []byte
		diag string
	}{
		{"missing priority", ruleBody(t, unix.AF_INET, unix.FR_ACT_TO_TBL, 100), "missing-priority"},
		{"duplicate priority", ruleBody(t, unix.AF_INET, unix.FR_ACT_TO_TBL, 100, p, p), "duplicate-priority"},
		{"flagged priority", ruleBody(t, unix.AF_INET, unix.FR_ACT_TO_TBL, 100, ruleAttr(unix.FRA_PRIORITY|netlink.NetByteOrder, 100)), "unsupported-priority"},
		{"flagged duplicate priority", ruleBody(t, unix.AF_INET, unix.FR_ACT_TO_TBL, 100, p, ruleAttr(unix.FRA_PRIORITY|netlink.Nested, 100)), "duplicate-priority"},
		{"short priority", ruleBody(t, unix.AF_INET, unix.FR_ACT_TO_TBL, 100, netlink.Attribute{Type: unix.FRA_PRIORITY, Data: []byte{1}}), "invalid-priority"},
		{"only mark", ruleBody(t, unix.AF_INET, unix.FR_ACT_TO_TBL, 100, p, mark), "incomplete-mark-selector"},
		{"only mask", ruleBody(t, unix.AF_INET, unix.FR_ACT_TO_TBL, 100, p, mask), "incomplete-mark-selector"},
		{"zero mask", ruleBody(t, unix.AF_INET, unix.FR_ACT_TO_TBL, 100, p, mark, ruleAttr(unix.FRA_FWMASK, 0)), "invalid-mark-selector"},
		{"mark outside mask", ruleBody(t, unix.AF_INET, unix.FR_ACT_TO_TBL, 100, p, ruleAttr(unix.FRA_FWMARK, 0x11), mask), "invalid-mark-selector"},
		{"duplicate mark", ruleBody(t, unix.AF_INET, unix.FR_ACT_TO_TBL, 100, p, mark, mark, mask), "duplicate-mark"},
		{"conflicting table", ruleBody(t, unix.AF_INET, unix.FR_ACT_TO_TBL, 100, p, ruleAttr(unix.FRA_TABLE, 101)), "conflicting-table"},
		{"duplicate table", ruleBody(t, unix.AF_INET, unix.FR_ACT_TO_TBL, 100, p, ruleAttr(unix.FRA_TABLE, 100), ruleAttr(unix.FRA_TABLE, 100)), "duplicate-table"},
		{"missing lookup table", ruleBody(t, unix.AF_INET, unix.FR_ACT_TO_TBL, 0, p), "unknown-lookup-table"},
		{"terminal table", ruleBody(t, unix.AF_INET, unix.FR_ACT_UNREACHABLE, 100, p), "unexpected-terminal-table"},
		{"goto attr", ruleBody(t, unix.AF_INET, unix.FR_ACT_TO_TBL, 100, p, ruleAttr(unix.FRA_GOTO, 5)), "unsupported-attribute"},
		{"active suppression", ruleBody(t, unix.AF_INET, unix.FR_ACT_TO_TBL, 100, p, ruleAttr(unix.FRA_SUPPRESS_PREFIXLEN, 0)), "active-suppress-prefix"},
		{"flagged suppression", ruleBody(t, unix.AF_INET, unix.FR_ACT_TO_TBL, 100, p, ruleAttr(unix.FRA_SUPPRESS_PREFIXLEN|netlink.Nested, ^uint32(0))), "unsupported-suppress-prefix"},
		{"duplicate suppression", ruleBody(t, unix.AF_INET, unix.FR_ACT_TO_TBL, 100, p, ruleAttr(unix.FRA_SUPPRESS_PREFIXLEN, ^uint32(0)), ruleAttr(unix.FRA_SUPPRESS_PREFIXLEN|netlink.NetByteOrder, ^uint32(0))), "duplicate-suppress-prefix"},
		{"duplicate suppression reverse", ruleBody(t, unix.AF_INET, unix.FR_ACT_TO_TBL, 100, p, ruleAttr(unix.FRA_SUPPRESS_PREFIXLEN|netlink.NetByteOrder, ^uint32(0)), ruleAttr(unix.FRA_SUPPRESS_PREFIXLEN, ^uint32(0))), "duplicate-suppress-prefix"},
		{"short suppression", ruleBody(t, unix.AF_INET, unix.FR_ACT_TO_TBL, 100, p, netlink.Attribute{Type: unix.FRA_SUPPRESS_PREFIXLEN, Data: []byte{0xff}}), "invalid-suppress-prefix"},
		{"flagged protocol", ruleBody(t, unix.AF_INET, unix.FR_ACT_TO_TBL, 100, p, netlink.Attribute{Type: unix.FRA_PROTOCOL | netlink.Nested, Data: []byte{4}}), "unsupported-protocol"},
		{"duplicate protocol", ruleBody(t, unix.AF_INET, unix.FR_ACT_TO_TBL, 100, p, netlink.Attribute{Type: unix.FRA_PROTOCOL, Data: []byte{4}}, netlink.Attribute{Type: unix.FRA_PROTOCOL | netlink.NetByteOrder, Data: []byte{4}}), "duplicate-protocol"},
		{"duplicate protocol reverse", ruleBody(t, unix.AF_INET, unix.FR_ACT_TO_TBL, 100, p, netlink.Attribute{Type: unix.FRA_PROTOCOL | netlink.NetByteOrder, Data: []byte{4}}, netlink.Attribute{Type: unix.FRA_PROTOCOL, Data: []byte{4}}), "duplicate-protocol"},
		{"long protocol", ruleBody(t, unix.AF_INET, unix.FR_ACT_TO_TBL, 100, p, ruleAttr(unix.FRA_PROTOCOL, 4)), "invalid-protocol"},
		{"compat mismatch 255", ruleBody(t, unix.AF_INET, unix.FR_ACT_TO_TBL, unix.RT_TABLE_COMPAT, p, ruleAttr(unix.FRA_TABLE, 255)), "conflicting-table"},
		{"compat missing extended table", ruleBody(t, unix.AF_INET, unix.FR_ACT_TO_TBL, unix.RT_TABLE_COMPAT, p), "ambiguous-compat-table"},
		{"other header mismatch extended", ruleBody(t, unix.AF_INET, unix.FR_ACT_TO_TBL, 100, p, ruleAttr(unix.FRA_TABLE, 256)), "conflicting-table"},
		{"unknown attr", ruleBody(t, unix.AF_INET, unix.FR_ACT_TO_TBL, 100, p, ruleAttr(100, 1)), "unsupported-attribute"},
		{"unknown action", ruleBody(t, unix.AF_INET, unix.FR_ACT_GOTO, 100, p), "unsupported-action"},
		{"unknown family", ruleBody(t, 0xff, unix.FR_ACT_TO_TBL, 100, p), "unsupported-family"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := DecodeLinuxRuleMessages(localRuleOrder(), [][]byte{tc.data})
			if err != nil || len(got) != 1 || !got[0].Unsupported || !slices.Contains(got[0].Diagnostics, tc.diag) {
				t.Fatalf("unrecognized semantics: %+v %v", got, err)
			}
			if tc.name == "compat missing extended table" && got[0].Table != nil {
				t.Fatal("ambiguous compat header returned a definite table")
			}
		})
	}
	for _, offset := range []int{1, 2, 3, 5, 6, 8, 9, 10, 11} {
		data := ruleBody(t, unix.AF_INET, unix.FR_ACT_TO_TBL, 100, p)
		data[offset] = 1
		got, err := DecodeLinuxRuleMessages(localRuleOrder(), [][]byte{data})
		if err != nil || !got[0].Unsupported {
			t.Fatalf("header %d accepted: %v", offset, err)
		}
	}
}
func TestLinuxRuleBoundsAndMalformed(t *testing.T) {
	good := ruleBody(t, unix.AF_INET, unix.FR_ACT_TO_TBL, 100, ruleAttr(unix.FRA_PRIORITY, 100))
	opposite := LinuxRuleBigEndian
	if localRuleOrder() == opposite {
		opposite = LinuxRuleLittleEndian
	}
	cases := []struct {
		name     string
		order    LinuxRuleByteOrder
		messages [][]byte
	}{
		{"unspecified order", "", nil}, {"opposite order", opposite, [][]byte{good}}, {"short", localRuleOrder(), [][]byte{good[:11]}},
		{"truncated attr", localRuleOrder(), [][]byte{good[:len(good)-1]}}, {"zero attr header", localRuleOrder(), [][]byte{append(make([]byte, 12), 0, 0, 0, 0)}},
		{"oversized", localRuleOrder(), [][]byte{make([]byte, maxLinuxRuleMessageBytes+1)}}, {"count", localRuleOrder(), make([][]byte, maxLinuxRuleMessages+1)},
		{"atomic error", localRuleOrder(), [][]byte{good, good[:2]}},
	}
	largeValid := ruleBody(t, unix.AF_INET, unix.FR_ACT_TO_TBL, 100, netlink.Attribute{Type: 100, Data: make([]byte, maxLinuxRuleMessageBytes-linuxRuleHeaderBytes-4)})
	if len(largeValid) != maxLinuxRuleMessageBytes {
		t.Fatal("invalid size fixture")
	}
	huge := make([][]byte, maxLinuxRuleSnapshotBytes/maxLinuxRuleMessageBytes+1)
	for i := range huge {
		huge[i] = largeValid
	}
	if got, err := DecodeLinuxRuleMessages(localRuleOrder(), huge[:len(huge)-1]); err != nil || len(got) != len(huge)-1 {
		t.Fatal("limit fixture must be valid")
	}
	cases = append(cases, struct {
		name     string
		order    LinuxRuleByteOrder
		messages [][]byte
	}{"total", localRuleOrder(), huge})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := DecodeLinuxRuleMessages(tc.order, tc.messages)
			if err == nil || got != nil {
				t.Fatalf("invalid accepted: %v", err)
			}
		})
	}
	got, err := DecodeLinuxRuleMessages(localRuleOrder(), nil)
	if err != nil || got == nil || len(got) != 0 {
		t.Fatal("empty input is not an empty untrusted observation")
	}
}
func FuzzDecodeLinuxRuleMessages(f *testing.F) {
	f.Add([]byte{2, 0, 0, 0, 100, 0, 0, 1, 0, 0, 0, 0, 8, 0, 6, 0, 100, 0, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > maxLinuxRuleMessageBytes {
			return
		}
		before := bytes.Clone(data)
		_, _ = DecodeLinuxRuleMessages(localRuleOrder(), [][]byte{data})
		if !bytes.Equal(before, data) {
			t.Fatal("input modified")
		}
	})
}
