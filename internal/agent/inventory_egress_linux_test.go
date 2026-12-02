//go:build linux

package agent

import (
	"net/netip"
	"os"
	"slices"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"switchyard/internal/domain"
	"switchyard/internal/inventory"
	"switchyard/internal/platform/openwrt"
)

func TestProjectLinuxInventoryEgressRejectsAmbiguousRoutes(t *testing.T) {
	makeInterface := func(name string, index uint32) NativeInventoryInterface {
		return NativeInventoryInterface{kernelIndex: index, Interface: domain.InventoryInterface{NativeName: name, Link: domain.InventoryLinkUp, AddressFamilies: []string{"ipv4", "ipv6"}}}
	}
	interfaces := []NativeInventoryInterface{makeInterface("wg0", 1), makeInterface("wan0", 2)}
	defaultRoute := func(family, prefix string, table, device uint32, gateway string) inventory.LocalRoute {
		return inventory.LocalRoute{Family: family, Destination: netip.MustParsePrefix(prefix), Table: table,
			Type: unix.RTN_UNICAST, OutputIfIndex: device, Gateway: netip.MustParseAddr(gateway)}
	}
	routes := []inventory.LocalRoute{
		defaultRoute("ipv4", "0.0.0.0/0", 41, 2, "192.0.2.1"),
		defaultRoute("ipv4", "0.0.0.0/0", 42, 1, "192.0.2.1"),
		defaultRoute("ipv4", "0.0.0.0/0", 42, 2, "192.0.2.3"),
		defaultRoute("ipv6", "::/0", 254, 2, "fe80::1"),
		defaultRoute("ipv4", "198.51.100.0/24", 44, 2, "192.0.2.1"),
	}
	projectLinuxInventoryEgress(interfaces, routes)
	if len(interfaces[0].Interface.EgressPaths) != 0 || len(interfaces[1].Interface.EgressPaths) != 2 ||
		interfaces[1].Interface.EgressPaths[0].RoutingTable != 41 || interfaces[1].Interface.EgressPaths[1].Gateway != "fe80::1" {
		t.Fatalf("unexpected observed routes: %#v", interfaces)
	}
}

func TestProjectOpenWrtInventoryEgressRequiresUniqueNetifdOwner(t *testing.T) {
	paths := []domain.InventoryEgressPath{{Family: "ipv4", Gateway: "192.0.2.1", NativeDevice: "eth0", RoutingTable: 254},
		{Family: "ipv6", Gateway: "fe80::1", NativeDevice: "eth0", RoutingTable: 254}}
	makeLogical := func(name string, paths []domain.InventoryEgressPath) openwrt.InventoryInterface {
		return openwrt.InventoryInterface{Name: name, ConfigurationID: "network/" + name, DefaultRoutes: paths,
			Runtime: &openwrt.NetworkInterface{Section: name, L3Device: "eth0", Up: true, Available: true}}
	}
	kernel := NativeInventoryCensus{Interfaces: []NativeInventoryInterface{{Interface: domain.InventoryInterface{
		NativeName: "eth0", Link: domain.InventoryLinkUp, AddressFamilies: []string{"ipv4", "ipv6"}, EgressPaths: paths,
	}}}}
	wan := makeLogical("wan", paths[:1])
	wan6 := makeLogical("wan6", paths[1:])
	unknown := makeLogical("extra", nil)
	result := projectOpenWrtInventory(openwrt.NativeInventory{Interfaces: []openwrt.InventoryInterface{wan, wan6, unknown}}, kernel)
	if len(result.Interfaces[0].Interface.EgressPaths) != 1 || result.Interfaces[0].Interface.EgressPaths[0].Family != "ipv4" ||
		len(result.Interfaces[1].Interface.EgressPaths) != 1 || result.Interfaces[1].Interface.EgressPaths[0].Family != "ipv6" || len(result.Interfaces[2].Interface.EgressPaths) != 0 {
		t.Fatalf("could not identify separate IPv4 and IPv6 logical interfaces: %#v", result.Interfaces)
	}
	unknown.DefaultRoutes = paths[:1]
	result = projectOpenWrtInventory(openwrt.NativeInventory{Interfaces: []openwrt.InventoryInterface{wan, wan6, unknown}}, kernel)
	if len(result.Interfaces[0].Interface.EgressPaths) != 0 || len(result.Interfaces[1].Interface.EgressPaths) != 1 || len(result.Interfaces[2].Interface.EgressPaths) != 0 {
		t.Fatalf("shared IPv4 route produced ambiguous ownership: %#v", result.Interfaces)
	}
}

func TestInventoryEgressActualLinuxDefaultRoute(t *testing.T) {
	if os.Getenv("SWITCHYARD_TEST_NATIVE_EGRESS") != "isolated" {
		t.Skip("run inside the dedicated network namespace with two native routes")
	}
	ns, err := os.Stat("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	identity := ns.Sys().(*syscall.Stat_t)
	census, err := (LinuxInventoryCollector{NamespaceDevice: uint64(identity.Dev), NamespaceInode: identity.Ino}).Collect(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(census.Interfaces, func(i NativeInventoryInterface) bool { return i.Interface.NativeName == "sye0" })
	if index == -1 {
		t.Fatal("expected isolated native interface")
	}
	got := census.Interfaces[index].Interface.EgressPaths
	if len(got) != 2 || got[0].Family != "ipv4" || got[0].RoutingTable != 101 || got[0].Gateway != "192.0.2.1" ||
		got[1].Family != "ipv6" || got[1].RoutingTable != 102 || got[1].Gateway != "2001:db8::1" {
		t.Fatalf("kernel-observed egress evidence: %+v", got)
	}
}
