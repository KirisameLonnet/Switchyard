package opnsense

import "testing"

func TestInventoryEgressReadsOnlyUnambiguousNativeDefault(t *testing.T) {
	defaultRoute := fibRouteEntry{Destination: "default", Gateway: "fe80::1%igc1", Flags: "UGS", Device: "igc1"}
	rows := []fibRouteEntry{defaultRoute, {Destination: "2001:db8::/64", Device: "igc0"}}
	got, ok := observedInventoryDefault(rows, "ipv6")
	if !ok || got.Gateway != "fe80::1" || got.NativeDevice != "igc1" || got.RoutingTable != 0 {
		t.Fatalf("native FIB default was not read: %#v", got)
	}
	for _, conflict := range []fibRouteEntry{
		{Destination: "default", Gateway: "fe80::1%igc0", Flags: "UGS", Device: "igc1"},
		{Destination: "default", Gateway: "fe80::1%igc1", Flags: "UGRS", Device: "igc1"},
		{Destination: "default", Gateway: "fe80::1%igc1", Flags: "UGS", Device: "igc1", Group: []byte("1")},
	} {
		if _, ok := observedInventoryDefault([]fibRouteEntry{conflict}, "ipv6"); ok {
			t.Fatalf("unexpected native default path: %#v", conflict)
		}
	}
	if _, ok := observedInventoryDefault([]fibRouteEntry{defaultRoute, defaultRoute}, "ipv6"); ok {
		t.Fatal("ambiguous defaults became a candidate")
	}
}
