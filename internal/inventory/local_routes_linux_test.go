package inventory

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/jsimonetti/rtnetlink"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func routeFixture(t *testing.T, attrs ...netlink.Attribute) []byte {
	t.Helper()
	base, err := (&rtnetlink.RouteMessage{Family: unix.AF_INET, DstLength: 24, Table: 100, Type: unix.RTN_UNICAST}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := netlink.MarshalAttributes(attrs)
	if err != nil {
		t.Fatal(err)
	}
	return append(base, encoded...)
}
func integerAttr(kind uint16, value uint32) netlink.Attribute {
	data := make([]byte, 4)
	binary.NativeEndian.PutUint32(data, value)
	return netlink.Attribute{Type: kind, Data: data}
}
func packet(t *testing.T, typ uint16, flags netlink.HeaderFlags, seq, pid uint32, data []byte) []byte {
	t.Helper()
	length := (unix.NLMSG_HDRLEN + len(data) + 3) &^ 3
	message := netlink.Message{Header: netlink.Header{Length: uint32(length), Type: netlink.HeaderType(typ), Flags: flags, Sequence: seq, PID: pid}, Data: data}
	b, err := message.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func TestDecodeLocalRouteAttributes(t *testing.T) {
	data := routeFixture(t, netlink.Attribute{Type: unix.RTA_DST, Data: []byte{198, 51, 100, 0}}, integerAttr(unix.RTA_OIF, 4), integerAttr(unix.RTA_PRIORITY, 12), netlink.Attribute{Type: unix.RTA_GATEWAY, Data: []byte{192, 0, 2, 1}})
	got, err := decodeLocalRoute(data)
	if err != nil {
		t.Fatal(err)
	}
	if got.Family != "ipv4" || got.Destination != netip.MustParsePrefix("198.51.100.0/24") || got.Table != 100 || got.OutputIfIndex != 4 || got.Gateway != netip.MustParseAddr("192.0.2.1") || got.Metric == nil || *got.Metric != 12 || got.Unsupported {
		t.Fatal("route interpretation mismatch")
	}
	for _, extra := range []netlink.Attribute{{Type: unix.RTA_MULTIPATH, Data: []byte{1, 2, 3, 4}}, {Type: 222, Data: []byte{1}}, {Type: unix.RTA_PREFSRC, Data: []byte{192, 0, 2, 2}}} {
		other := routeFixture(t, netlink.Attribute{Type: unix.RTA_DST, Data: []byte{198, 51, 100, 0}}, extra)
		got, err = decodeLocalRoute(other)
		if err != nil || !got.Unsupported {
			t.Fatalf("unsupported semantic not marked: %v", err)
		}
	}
	for _, source := range [][]byte{{192, 0, 2, 2}, {127, 0, 0, 1}, {169, 254, 1, 2}} {
		body := routeFixture(t, netlink.Attribute{Type: unix.RTA_DST, Data: []byte{198, 51, 100, 0}},
			integerAttr(unix.RTA_OIF, 4), netlink.Attribute{Type: unix.RTA_PREFSRC, Data: source})
		route, err := decodeLocalRoute(body)
		if err != nil || route.Unsupported {
			t.Fatalf("valid preferred source prevented route observation: %v %v", route, err)
		}
	}
	for _, bad := range [][]byte{
		routeFixture(t, netlink.Attribute{Type: unix.RTA_DST, Data: []byte{1, 2, 3, 4}}, netlink.Attribute{Type: unix.RTA_DST, Data: []byte{1, 2, 3, 4}}),
		routeFixture(t, netlink.Attribute{Type: unix.RTA_DST, Data: []byte{1, 2, 3}}),
		routeFixture(t, netlink.Attribute{Type: unix.RTA_PREFSRC, Data: []byte{0, 0, 0, 0}}),
		routeFixture(t, integerAttr(unix.RTA_OIF, 4)),
		make([]byte, unix.SizeofRtMsg-1),
	} {
		if _, err = decodeLocalRoute(bad); !errors.Is(err, ErrLocalRoutesUnknown) {
			t.Fatal("invalid route accepted")
		}
	}
}

func TestDecodeAttributeFreeDefaultRoutes(t *testing.T) {
	for _, tc := range []struct {
		family       uint8
		prefix, name string
	}{
		{unix.AF_INET, "0.0.0.0/0", "ipv4"},
		{unix.AF_INET6, "::/0", "ipv6"},
	} {
		data, err := (&rtnetlink.RouteMessage{Family: tc.family, Table: 100, Type: unix.RTN_BLACKHOLE}).MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		got, err := decodeLocalRoute(data)
		if err != nil || got.Family != tc.name || got.Destination != netip.MustParsePrefix(tc.prefix) || got.Table != 100 || got.Type != unix.RTN_BLACKHOLE || got.Gateway.IsValid() || got.OutputIfIndex != 0 || got.Metric != nil || got.Unsupported {
			t.Fatalf("attribute-free %s route incorrectly decoded: %v", tc.name, err)
		}
		data, err = (&rtnetlink.RouteMessage{Family: tc.family, Table: 100, Type: unix.RTN_UNICAST}).MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		got, err = decodeLocalRoute(data)
		if err != nil || !got.Unsupported || got.OutputIfIndex != 0 || got.Gateway.IsValid() {
			t.Fatalf("attribute-free %s unicast must be unknown: %v", tc.name, err)
		}
	}
}

func TestDecodeLocalRouteExtendedTable(t *testing.T) {
	for _, family := range []uint8{unix.AF_INET, unix.AF_INET6} {
		base, err := (&rtnetlink.RouteMessage{Family: family, Table: unix.RT_TABLE_COMPAT, Type: unix.RTN_UNICAST, Protocol: unix.RTPROT_STATIC}).MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		for _, table := range []uint32{4001, 100} {
			attrs, err := netlink.MarshalAttributes([]netlink.Attribute{integerAttr(unix.RTA_TABLE, table), integerAttr(unix.RTA_OIF, 4)})
			if err != nil {
				t.Fatal(err)
			}
			route, err := decodeLocalRoute(append(slices.Clone(base), attrs...))
			if err != nil || route.Table != table || route.Unsupported != (table < 256) {
				t.Fatalf("family %d table %d: %+v (%v)", family, table, route, err)
			}
		}
	}
}

func TestDecodeStableIPv6RouteMetadata(t *testing.T) {
	cache := make([]byte, 32)
	base, err := (&rtnetlink.RouteMessage{Family: unix.AF_INET6, Table: 101, Type: unix.RTN_UNICAST, Protocol: unix.RTPROT_BIRD}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	decode := func(preference []byte) (LocalRoute, error) {
		attrs, err := netlink.MarshalAttributes([]netlink.Attribute{integerAttr(unix.RTA_OIF, 4),
			{Type: unix.RTA_PREF, Data: preference}, {Type: unix.RTA_CACHEINFO, Data: cache}})
		if err != nil {
			t.Fatal(err)
		}
		return decodeLocalRoute(append(slices.Clone(base), attrs...))
	}
	if row, err := decode([]byte{0}); err != nil || row.Unsupported {
		t.Fatalf("the permanent IPv6 default with ordinary metadata was not decoded: %v", err)
	}
	binary.NativeEndian.PutUint32(cache[8:12], 10)
	if row, err := decode([]byte{0}); err != nil || !row.Unsupported {
		t.Fatalf("an expiring IPv6 route was treated as stable: %v", err)
	}
	if _, err := decode([]byte{2}); !errors.Is(err, ErrLocalRoutesUnknown) {
		t.Fatalf("invalid IPv6 default router preference yielded %v", err)
	}
}

func FuzzDecodeLocalRoute(f *testing.F) {
	for _, family := range []uint8{unix.AF_INET, unix.AF_INET6} {
		data, err := (&rtnetlink.RouteMessage{Family: family, Table: 100, Type: unix.RTN_BLACKHOLE}).MarshalBinary()
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
	}
	f.Add([]byte{0, 1, 2})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > maxRouteDatagram {
			t.Skip()
		}
		first, err1 := decodeLocalRoute(data)
		second, err2 := decodeLocalRoute(data)
		if (err1 == nil) != (err2 == nil) || !reflect.DeepEqual(first, second) {
			t.Fatal("route decoder is not deterministic")
		}
		if err1 == nil && (!first.Destination.IsValid() || (first.Family != "ipv4" && first.Family != "ipv6")) {
			t.Fatal("invalid successful observation")
		}
	})
}

func TestRouteDumpCompletionInterruptionAndBounds(t *testing.T) {
	data := routeFixture(t, netlink.Attribute{Type: unix.RTA_DST, Data: []byte{198, 51, 100, 0}})
	route := packet(t, unix.RTM_NEWROUTE, netlink.Multi, 1, 42, data)
	done := packet(t, unix.NLMSG_DONE, netlink.Multi, 1, 42, []byte{0, 0, 0, 0})
	d := routeDump{sequence: 1, pid: 42, routes: make([]LocalRoute, 0)}
	complete, err := d.addDatagram(append(route, done...))
	if err != nil || !complete || len(d.routes) != 1 {
		t.Fatal("clean dump rejected")
	}
	if _, err = d.addDatagram(done); err == nil {
		t.Fatal("data after done accepted")
	}
	for _, bad := range [][]byte{
		packet(t, unix.NLMSG_DONE, netlink.Multi|netlink.DumpInterrupted, 1, 42, nil),
		packet(t, unix.NLMSG_DONE, netlink.Multi|netlink.DumpFiltered, 1, 42, nil),
		packet(t, unix.NLMSG_DONE, 0, 1, 42, nil),
		packet(t, unix.NLMSG_DONE, netlink.Multi, 2, 42, nil),
		packet(t, unix.NLMSG_DONE, netlink.Multi, 1, 43, nil),
		append(append([]byte(nil), route...), 0),
		make([]byte, maxRouteDatagram+1),
	} {
		state := routeDump{sequence: 1, pid: 42}
		if _, err := state.addDatagram(bad); err == nil {
			t.Fatal("invalid dump accepted")
		}
	}
	state := routeDump{sequence: 1, pid: 42, total: maxRouteBytes}
	if _, err := state.addDatagram(route); err == nil {
		t.Fatal("total size limit ignored")
	}
	state = routeDump{sequence: 1, pid: 42, count: maxRouteMessages}
	if _, err := state.addDatagram(done); err == nil {
		t.Fatal("message count limit ignored")
	}
	errno := make([]byte, 4)
	errnoValue := -int32(syscall.EACCES)
	binary.NativeEndian.PutUint32(errno, uint32(errnoValue))
	state = routeDump{sequence: 1, pid: 42}
	if _, err := state.addDatagram(packet(t, unix.NLMSG_ERROR, 0, 1, 42, errno)); !errors.Is(err, ErrLocalRoutesPermission) {
		t.Fatalf("permission: %v", err)
	}
	if !errors.Is(routeErr(syscall.EPERM), ErrLocalRoutesPermission) || !errors.Is(routeErr(errors.New("private")), ErrLocalRoutesUnknown) {
		t.Fatal("error classification")
	}
}

func TestRouteDatagramRejectsTruncationAndUntrustedSender(t *testing.T) {
	done := packet(t, unix.NLMSG_DONE, netlink.Multi, 1, 42, []byte{0, 0, 0, 0})
	for _, tc := range []struct {
		flags  int
		source unix.Sockaddr
	}{
		{unix.MSG_TRUNC, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}},
		{unix.MSG_CTRUNC, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}},
		{0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Pid: 99}},
		{0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: 1}},
		{0, &unix.SockaddrNetlink{Family: unix.AF_UNIX}},
		{0, nil},
	} {
		state := routeDump{sequence: 1, pid: 42}
		if _, err := consumeRouteDatagram(&state, done, tc.flags, tc.source); err == nil || state.done {
			t.Fatal("unsafe datagram accepted")
		}
	}
	state := routeDump{sequence: 1, pid: 42}
	if done, err := consumeRouteDatagram(&state, done, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil || !done {
		t.Fatal("kernel datagram rejected")
	}
}

func TestRouteSortAndCancelledBeforeQuery(t *testing.T) {
	items := []LocalRoute{{Family: "ipv6", Destination: netip.MustParsePrefix("::/0"), Table: 10}, {Family: "ipv4", Destination: netip.MustParsePrefix("0.0.0.0/0"), Table: 10}}
	other := append([]LocalRoute(nil), items...)
	sortRoutes(items)
	other[0], other[1] = other[1], other[0]
	sortRoutes(other)
	if !reflect.DeepEqual(items, other) {
		t.Fatal("ordering is unstable")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result, err := ObserveLocalRoutes(ctx)
	if !errors.Is(err, context.Canceled) || result.Routes != nil || result.Complete {
		t.Fatal("cancelled query accepted")
	}
}

// This helper is run only by the isolated script after verifying a parent
// network namespace file descriptor. It never prints route contents.
func TestIsolatedRealLocalRoutes(t *testing.T) {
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
	result, err := ObserveLocalRoutes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if result.Complete {
		t.Fatal("non-atomic dump claimed complete")
	}
	seen4, seen6 := false, false
	for _, route := range result.Routes {
		if route.Table == 100 && route.Destination == netip.MustParsePrefix("198.51.100.0/24") {
			seen4 = true
		}
		if route.Table == 100 && route.Destination == netip.MustParsePrefix("2001:db8:1234::/48") {
			seen6 = true
		}
	}
	if !seen4 || !seen6 {
		t.Fatal("isolated route fixtures not observed")
	}
}
