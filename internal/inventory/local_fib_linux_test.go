package inventory

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/jsimonetti/rtnetlink"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func fibQuery() LocalFIBQuery {
	return LocalFIBQuery{Source: netip.MustParseAddr("192.0.2.1"), Destination: netip.MustParseAddr("198.51.100.10"), Mark: 0x12, IngressIfIndex: 3, ExpectedTable: 100, ExpectedIfIndex: 4}
}

func TestFIBQueryEncodesExplicitPacketFields(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		query := fibQuery()
		bits := uint8(32)
		family := uint8(unix.AF_INET)
		if v6 {
			query.Source = netip.MustParseAddr("2001:db8:1::1")
			query.Destination = netip.MustParseAddr("2001:db8:2::1")
			bits = 128
			family = unix.AF_INET6
		}
		data, err := encodeLocalFIBQuery(query, 1, 42)
		if err != nil {
			t.Fatal(err)
		}
		var message netlink.Message
		if err = message.UnmarshalBinary(data); err != nil {
			t.Fatal(err)
		}
		if message.Header.Type != netlink.HeaderType(unix.RTM_GETROUTE) || message.Header.Flags != netlink.Request || message.Header.Sequence != 1 || message.Header.PID != 42 {
			t.Fatal("bad query header")
		}
		var route rtnetlink.RouteMessage
		if err = route.UnmarshalBinary(message.Data[:unix.SizeofRtMsg]); err != nil || route.Family != family || route.DstLength != bits || route.SrcLength != bits || route.Flags != unix.RTM_F_FIB_MATCH|unix.RTM_F_LOOKUP_TABLE {
			t.Fatal("bad query scope")
		}
		attrs, err := parseLinuxAttributes(message.Data[unix.SizeofRtMsg:])
		if err != nil || len(attrs) != 4 {
			t.Fatal("bad query attributes")
		}
		byType := map[uint16][]byte{}
		for _, a := range attrs {
			byType[a.Type] = a.Data
		}
		if string(byType[unix.RTA_SRC]) != string(query.Source.AsSlice()) || string(byType[unix.RTA_DST]) != string(query.Destination.AsSlice()) || binary.NativeEndian.Uint32(byType[unix.RTA_MARK]) != query.Mark || binary.NativeEndian.Uint32(byType[unix.RTA_IIF]) != query.IngressIfIndex {
			t.Fatal("source, destination, mark or ingress not encoded")
		}
	}
	for _, query := range []LocalFIBQuery{{}, {Source: netip.MustParseAddr("::ffff:192.0.2.1"), Destination: netip.MustParseAddr("::ffff:192.0.2.2"), IngressIfIndex: 1, ExpectedTable: 1, ExpectedIfIndex: 1}, {Source: netip.MustParseAddr("fe80::1"), Destination: netip.MustParseAddr("2001:db8::1"), IngressIfIndex: 1, ExpectedTable: 1, ExpectedIfIndex: 1}} {
		if _, err := encodeLocalFIBQuery(query, 1, 42); err == nil {
			t.Fatal("invalid query accepted")
		}
	}
}

func TestFIBReplyRejectsUncertaintyAndMalformedPackets(t *testing.T) {
	query := fibQuery()
	source := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
	route := routeFixture(t, netlink.Attribute{Type: unix.RTA_DST, Data: []byte{198, 51, 100, 0}}, integerAttr(unix.RTA_OIF, 4))
	response := packet(t, unix.RTM_NEWROUTE, 0, 1, 42, route)
	got, err := decodeLocalFIBReply(response, 0, source, 1, 42, query)
	if err != nil || got.Status != LocalFIBMatch {
		t.Fatal("expected matching lookup")
	}
	query.ExpectedTable = 101
	got, err = decodeLocalFIBReply(response, 0, source, 1, 42, query)
	if err != nil || got.Status != LocalFIBMismatch {
		t.Fatal("expected mismatching lookup")
	}
	query.ExpectedTable = 100
	unknown := routeFixture(t, netlink.Attribute{Type: unix.RTA_DST, Data: []byte{198, 51, 100, 0}}, integerAttr(unix.RTA_OIF, 4), netlink.Attribute{Type: unix.RTA_MULTIPATH, Data: []byte{1}})
	got, err = decodeLocalFIBReply(packet(t, unix.RTM_NEWROUTE, 0, 1, 42, unknown), 0, source, 1, 42, query)
	if err != nil || got.Status != LocalFIBUnknown || got.Route.Destination.IsValid() {
		t.Fatal("unsupported route interpreted")
	}
	for _, tc := range []struct {
		data   []byte
		flags  int
		source unix.Sockaddr
	}{
		{response, unix.MSG_TRUNC, source}, {response, unix.MSG_CTRUNC, source}, {response, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Pid: 1}},
		{packet(t, unix.RTM_NEWROUTE, netlink.Multi, 1, 42, route), 0, source}, {packet(t, unix.RTM_NEWROUTE, 0, 2, 42, route), 0, source},
		{append(append([]byte(nil), response...), 0), 0, source}, {nil, 0, source}, {make([]byte, maxRouteDatagram+1), 0, source},
	} {
		if _, err := decodeLocalFIBReply(tc.data, tc.flags, tc.source, 1, 42, query); !errors.Is(err, ErrLocalRoutesUnknown) {
			t.Fatal("unsafe reply accepted")
		}
	}
	code := make([]byte, 4)
	negative := -int32(unix.EACCES)
	binary.NativeEndian.PutUint32(code, uint32(negative))
	if _, err := decodeLocalFIBReply(packet(t, unix.NLMSG_ERROR, 0, 1, 42, code), 0, source, 1, 42, query); !errors.Is(err, ErrLocalRoutesPermission) {
		t.Fatal("permission not distinguished")
	}
	negative = -int32(unix.ENETUNREACH)
	binary.NativeEndian.PutUint32(code, uint32(negative))
	got, err = decodeLocalFIBReply(packet(t, unix.NLMSG_ERROR, 0, 1, 42, code), 0, source, 1, 42, query)
	if err != nil || got.Status != LocalFIBUnknown {
		t.Fatal("unreachable must be unknown")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err = QueryLocalFIB(ctx, query); !errors.Is(err, context.Canceled) {
		t.Fatal("cancel ignored")
	}
}

func FuzzDecodeLocalFIBReply(f *testing.F) {
	f.Add([]byte{})
	data, err := (&rtnetlink.RouteMessage{Family: unix.AF_INET, Table: 100, Type: unix.RTN_BLACKHOLE}).MarshalBinary()
	if err != nil {
		f.Fatal(err)
	}
	message := netlink.Message{Header: netlink.Header{Length: uint32(unix.NLMSG_HDRLEN + len(data)), Type: netlink.HeaderType(unix.RTM_NEWROUTE), Sequence: 1, PID: 42}, Data: data}
	encoded, err := message.MarshalBinary()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(encoded)
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > maxRouteDatagram {
			t.Skip()
		}
		result, err := decodeLocalFIBReply(data, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}, 1, 42, fibQuery())
		if err == nil && result.Status != LocalFIBMatch && result.Status != LocalFIBMismatch && result.Status != LocalFIBUnknown {
			t.Fatal("invalid result status")
		}
	})
}

func TestFIBReplyMetadataIsValidatedBeforeIgnoring(t *testing.T) {
	query := fibQuery()
	source := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
	base := []netlink.Attribute{{Type: unix.RTA_DST, Data: []byte{198, 51, 100, 0}}, integerAttr(unix.RTA_OIF, 4)}
	check := func(extra ...netlink.Attribute) (LocalFIBResult, error) {
		attrs := append(append([]netlink.Attribute(nil), base...), extra...)
		return decodeLocalFIBReply(packet(t, unix.RTM_NEWROUTE, 0, 1, 42, routeFixture(t, attrs...)), 0, source, 1, 42, query)
	}
	got, err := check(integerAttr(unix.RTA_IIF, 3), netlink.Attribute{Type: unix.RTA_CACHEINFO, Data: make([]byte, 32)},
		netlink.Attribute{Type: unix.RTA_PREF, Data: []byte{1}}, netlink.Attribute{Type: unix.RTA_PREFSRC, Data: []byte{198, 51, 100, 2}})
	if err != nil || got.Status != LocalFIBMatch {
		t.Fatal("valid response metadata rejected")
	}
	badCache := make([]byte, 32)
	binary.NativeEndian.PutUint32(badCache[12:16], 1)
	for _, extra := range [][]netlink.Attribute{
		{integerAttr(unix.RTA_IIF, 4)},
		{integerAttr(unix.RTA_IIF, 3), integerAttr(unix.RTA_IIF, 3)},
		{{Type: unix.RTA_IIF | netlink.NetByteOrder, Data: []byte{0, 0, 0, 3}}},
		{{Type: unix.RTA_CACHEINFO, Data: make([]byte, 31)}},
		{{Type: unix.RTA_CACHEINFO, Data: badCache}},
		{{Type: unix.RTA_PREF, Data: []byte{2}}},
		{{Type: unix.RTA_PREFSRC, Data: []byte{0, 0, 0, 0}}},
		{{Type: unix.RTA_PREFSRC, Data: netip.MustParseAddr("2001:db8::1").AsSlice()}},
		{{Type: unix.RTA_PREFSRC | netlink.NetByteOrder, Data: []byte{198, 51, 100, 2}}},
	} {
		if _, err = check(extra...); !errors.Is(err, ErrLocalRoutesUnknown) {
			t.Fatal("invalid response metadata accepted")
		}
	}
}

func TestIsolatedRealLocalFIB(t *testing.T) {
	if os.Getenv("SWITCHYARD_TEST_PARENT_NETNS_FD") != "9" {
		t.Skip("requires isolated namespace test script")
	}
	parent, err := os.Readlink("/proc/self/fd/9")
	if err != nil {
		t.Fatal("missing namespace witness")
	}
	current, err := os.Readlink("/proc/self/ns/net")
	if err != nil || !strings.HasPrefix(parent, "net:[") || !strings.HasSuffix(parent, "]") || !strings.HasPrefix(current, "net:[") || parent == current {
		t.Fatal("network namespace isolation not verified")
	}
	ingress, err := net.InterfaceByName("sy-in")
	if err != nil {
		t.Fatal("missing ingress fixture")
	}
	out, err := net.InterfaceByName("sy-out")
	if err != nil {
		t.Fatal("missing egress fixture")
	}
	fallback, err := net.InterfaceByName("sy-fallback")
	if err != nil {
		t.Fatal("missing fallback fixture")
	}
	queries := []LocalFIBQuery{
		{Source: netip.MustParseAddr("192.0.2.1"), Destination: netip.MustParseAddr("198.51.100.10"), Mark: 0x12, IngressIfIndex: uint32(ingress.Index), ExpectedTable: 100, ExpectedIfIndex: uint32(out.Index)},
		{Source: netip.MustParseAddr("2001:db8:1::1"), Destination: netip.MustParseAddr("2001:db8:2::10"), Mark: 0x12, IngressIfIndex: uint32(ingress.Index), ExpectedTable: 100, ExpectedIfIndex: uint32(out.Index)},
	}
	for _, query := range queries {
		got, err := QueryLocalFIB(context.Background(), query)
		if err != nil || got.Status != LocalFIBMatch {
			t.Fatalf("marked lookup not matched: status=%s err=%v", got.Status, err)
		}
		query.Mark = 0
		got, err = QueryLocalFIB(context.Background(), query)
		if err != nil || got.Status != LocalFIBMismatch || got.Route.Table != unix.RT_TABLE_MAIN || got.Route.OutputIfIndex != uint32(fallback.Index) {
			t.Fatalf("main fallback not detected: status=%s err=%v", got.Status, err)
		}
	}
}
