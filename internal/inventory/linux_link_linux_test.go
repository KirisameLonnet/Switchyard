package inventory

import (
	"encoding/hex"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/jsimonetti/rtnetlink"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// goldenLink is a hand-encoded little-endian Linux ifinfomsg body, independent
// of the Go decoder: ifindex 2, type Ethernet, eth0, MTU 1500, carrier 1,
// operational up, ifalias "lan", and nested link kind "bridge".
const goldenLink = "00000100020000000100000000000000" +
	"090003006574683000000000" + "08000400dc050000" + "0500210001000000" +
	"0500100006000000" + "080014006c616e00" + "100012800b0001006272696467650000"

func linuxLinkFixture(t *testing.T, index uint32, attrs ...netlink.Attribute) []byte {
	t.Helper()
	head, err := (&rtnetlink.LinkMessage{Index: index, Type: 1}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	body, err := netlink.MarshalAttributes(attrs)
	if err != nil {
		t.Fatal(err)
	}
	return append(head, body...)
}

func attr(typ uint16, data ...byte) netlink.Attribute {
	return netlink.Attribute{Type: typ, Data: data}
}

func TestLinuxLinkFixedABI(t *testing.T) {
	if hostLinuxLinkByteOrder() != LinuxLinkLittleEndian {
		t.Skip("fixture is little-endian")
	}
	raw, err := hex.DecodeString(goldenLink)
	if err != nil {
		t.Fatal(err)
	}
	before := append([]byte(nil), raw...)
	got, err := DecodeLinuxLinkMessages(LinuxLinkLittleEndian, [][]byte{raw})
	if err != nil || len(got) != 1 {
		t.Fatalf("decode: %+v %v", got, err)
	}
	v := got[0]
	if v.IfIndex != 2 || v.NativeName == nil || *v.NativeName != "eth0" || v.NativeDescription == nil || *v.NativeDescription != "lan" || v.MTU == nil || *v.MTU != 1500 || v.Carrier != "up" || v.OperationalState != "up" || v.Kind == nil || *v.Kind != "bridge" || len(v.Diagnostics) != 0 {
		t.Fatalf("wrong observation: %+v", v)
	}
	if !reflect.DeepEqual(raw, before) {
		t.Fatal("input was mutated")
	}
	for i := range raw {
		raw[i] = 0
	}
	if *v.NativeName != "eth0" || *v.Kind != "bridge" || *v.NativeDescription != "lan" {
		t.Fatal("output aliases input")
	}
}

func TestLinuxLinkMissingDuplicateAndUnknownRemainUnknown(t *testing.T) {
	validName := attr(unix.IFLA_IFNAME, 'e', 't', 'h', '0', 0)
	validMTU := attr(unix.IFLA_MTU, 0, 0, 0, 0)
	// Encode numeric payload in the host ABI rather than assuming little-endian.
	if hostLinuxLinkByteOrder() == LinuxLinkLittleEndian {
		validMTU.Data = []byte{0xdc, 0x05, 0, 0}
	} else {
		validMTU.Data = []byte{0, 0, 0x05, 0xdc}
	}
	for _, tc := range []struct {
		name                string
		attrs               []netlink.Attribute
		diagnostic          string
		nameKnown, mtuKnown bool
	}{
		{"missing", nil, "missing-name", false, false},
		{"valid", []netlink.Attribute{validName, validMTU}, "missing-carrier", true, true},
		{"duplicate name", []netlink.Attribute{validName, validName, validMTU}, "duplicate-name", false, true},
		{"duplicate mtu", []netlink.Attribute{validName, validMTU, validMTU}, "duplicate-mtu", true, false},
		{"unknown attr", []netlink.Attribute{validName, validMTU, attr(0x1234, 1)}, "unrecognized-attribute", true, true},
		{"bad string", []netlink.Attribute{attr(unix.IFLA_IFNAME, 'e', 0, 'x', 0), validMTU}, "invalid-name", false, true},
		{"flag on name", []netlink.Attribute{attr(unix.IFLA_IFNAME|netlink.NetByteOrder, 'e', 0), validMTU}, "unsupported-name", false, true},
		{"short mtu", []netlink.Attribute{validName, attr(unix.IFLA_MTU, 1)}, "invalid-mtu", true, false},
		{"unknown carrier", []netlink.Attribute{validName, validMTU, attr(unix.IFLA_CARRIER, 2)}, "invalid-carrier", true, true},
		{"unknown operational state", []netlink.Attribute{validName, validMTU, attr(unix.IFLA_OPERSTATE, 99)}, "invalid-operational-state", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := DecodeLinuxLinkMessages(hostLinuxLinkByteOrder(), [][]byte{linuxLinkFixture(t, 1, tc.attrs...)})
			if err != nil || len(got) != 1 || !slices.Contains(got[0].Diagnostics, tc.diagnostic) {
				t.Fatalf("observation: %+v %v", got, err)
			}
			if (got[0].NativeName != nil) != tc.nameKnown || (got[0].MTU != nil) != tc.mtuKnown || got[0].Carrier != "unknown" || got[0].OperationalState != "unknown" {
				t.Fatalf("invented value: %+v", got[0])
			}
		})
	}
}

func TestLinuxLinkNestedInfoAndDeterminism(t *testing.T) {
	kind := attr(unix.IFLA_INFO_KIND, 'v', 'l', 'a', 'n', 0)
	flaggedNetwork := attr(unix.IFLA_INFO_KIND|netlink.NetByteOrder, 'v', 'l', 'a', 'n', 0)
	flaggedNested := attr(unix.IFLA_INFO_KIND|netlink.Nested, 'v', 'l', 'a', 'n', 0)
	for _, tc := range []struct {
		name     string
		attrs    []netlink.Attribute
		expected *string
		diag     string
	}{
		{"kind", []netlink.Attribute{kind}, ptrString("vlan"), ""},
		{"duplicate", []netlink.Attribute{kind, kind}, nil, "duplicate-kind"},
		{"flagged network", []netlink.Attribute{flaggedNetwork}, nil, "unsupported-kind"},
		{"flagged nested", []netlink.Attribute{flaggedNested}, nil, "unsupported-kind"},
		{"normal then flagged network", []netlink.Attribute{kind, flaggedNetwork}, nil, "duplicate-kind"},
		{"flagged network then normal", []netlink.Attribute{flaggedNetwork, kind}, nil, "duplicate-kind"},
		{"normal then flagged nested", []netlink.Attribute{kind, flaggedNested}, nil, "duplicate-kind"},
		{"flagged nested then normal", []netlink.Attribute{flaggedNested, kind}, nil, "duplicate-kind"},
		{"extra unknown", []netlink.Attribute{kind, attr(99, 0)}, ptrString("vlan"), "unrecognized-link-info"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inner, err := netlink.MarshalAttributes(tc.attrs)
			if err != nil {
				t.Fatal(err)
			}
			data := linuxLinkFixture(t, 2, netlink.Attribute{Type: unix.IFLA_LINKINFO | netlink.Nested, Data: inner})
			got, err := DecodeLinuxLinkMessages(hostLinuxLinkByteOrder(), [][]byte{data})
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got[0].Kind, tc.expected) || tc.diag != "" && !slices.Contains(got[0].Diagnostics, tc.diag) {
				t.Fatalf("kind: %+v", got[0])
			}
		})
	}
	a, b := linuxLinkFixture(t, 2), linuxLinkFixture(t, 1)
	first, err := DecodeLinuxLinkMessages(hostLinuxLinkByteOrder(), [][]byte{a, b})
	if err != nil {
		t.Fatal(err)
	}
	second, err := DecodeLinuxLinkMessages(hostLinuxLinkByteOrder(), [][]byte{b, a})
	if err != nil || !reflect.DeepEqual(first, second) || first[0].IfIndex != 1 {
		t.Fatalf("not deterministic: %+v %+v %v", first, second, err)
	}
}

func ptrString(value string) *string { return &value }

func TestLinuxLinkMalformedAndLimits(t *testing.T) {
	order := hostLinuxLinkByteOrder()
	other := LinuxLinkLittleEndian
	if order == other {
		other = LinuxLinkBigEndian
	}
	valid := linuxLinkFixture(t, 1, attr(unix.IFLA_IFNAME, 'a', 0))
	bad := append([]byte(nil), valid[:16]...)
	bad = append(bad, 1, 0, 3, 0)
	truncated := valid[:len(valid)-1]
	nestedBad := linuxLinkFixture(t, 1, netlink.Attribute{Type: unix.IFLA_LINKINFO | netlink.Nested, Data: []byte{1, 2, 3}})
	for name, input := range map[string][][]byte{
		"short": {{1, 2, 3}}, "bad attribute": {bad}, "truncated padding": {truncated}, "bad nested": {nestedBad},
		"zero index": {linuxLinkFixture(t, 0)}, "duplicate index": {valid, valid}, "oversized": {make([]byte, maxLinuxLinkMessageBytes+1)},
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := DecodeLinuxLinkMessages(order, input); err == nil || got != nil {
				t.Fatalf("invalid accepted: %+v %v", got, err)
			}
		})
	}
	if got, err := DecodeLinuxLinkMessages(other, [][]byte{valid}); err == nil || got != nil {
		t.Fatal("wrong byte order accepted")
	}
	if got, err := DecodeLinuxLinkMessages("unknown", [][]byte{valid}); err == nil || got != nil {
		t.Fatal("unspecified byte order accepted")
	}
	tooMany := make([][]byte, maxLinuxLinkMessages+1)
	if got, err := DecodeLinuxLinkMessages(order, tooMany); err == nil || got != nil {
		t.Fatal("unbounded message count")
	}
	var overBudget [][]byte
	for i := 1; i <= 72; i++ {
		overBudget = append(overBudget, linuxLinkFixture(t, uint32(i), netlink.Attribute{Type: 0x1234, Data: make([]byte, 60000)}))
	}
	if got, err := DecodeLinuxLinkMessages(order, overBudget); err == nil || got != nil {
		t.Fatal("unbounded aggregate snapshot")
	}
	long := linuxLinkFixture(t, 1, attr(unix.IFLA_IFNAME, append([]byte(strings.Repeat("x", 16)), 0)...))
	if got, err := DecodeLinuxLinkMessages(order, [][]byte{long}); err != nil || got[0].NativeName != nil || !slices.Contains(got[0].Diagnostics, "invalid-name") {
		t.Fatalf("long name: %+v %v", got, err)
	}
}

func FuzzDecodeLinuxLinkMessages(f *testing.F) {
	seed, _ := hex.DecodeString(goldenLink)
	f.Add(seed)
	f.Add([]byte{1, 2, 3})
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = DecodeLinuxLinkMessages(hostLinuxLinkByteOrder(), [][]byte{b})
	})
}
