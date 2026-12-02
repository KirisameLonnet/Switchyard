//go:build linux

package agent

import (
	"testing"

	"switchyard/internal/domain"
	"switchyard/internal/platform/openwrt"
)

func TestOpenWrtInventoryKeepsLogicalIdentitySeparateFromKernelDevice(t *testing.T) {
	native := openwrt.NativeInventory{Interfaces: []openwrt.InventoryInterface{{Name: "lan", ConfigurationID: "network/lan", Description: "UCI description",
		Runtime: &openwrt.NetworkInterface{Section: "lan", L3Device: "br-lan", Up: true, Available: true}}}}
	kernel := NativeInventoryCensus{BootID: "native-boot", Interfaces: []NativeInventoryInterface{{Continuity: "kernel-object", Interface: domain.InventoryInterface{
		NativeName: "br-lan", NativeDescription: "Kernel alias", MTU: 1500, AddressFamilies: []string{"ipv4", "ipv6"}, Link: domain.InventoryLinkUp}}}}
	before := projectOpenWrtInventory(native, kernel)
	item := before.Interfaces[0]
	if item.Interface.NativeName != "lan" || item.Interface.NativeConfigID != "network/lan" || item.Interface.NativeDescription != "UCI description" ||
		item.Interface.Identity != domain.InventoryInterfaceUncertain || item.Interface.MTU != 1500 || len(item.Interface.AddressFamilies) != 2 {
		t.Fatalf("projection invented an identity or lost native state: %+v", before)
	}
	native.Interfaces[0].Runtime.L3Device = "renamed-device"
	kernel.Interfaces[0].Interface.NativeName = "renamed-device"
	kernel.Interfaces[0].Continuity = "new-kernel-object"
	after := projectOpenWrtInventory(native, kernel)
	if after.Interfaces[0].Continuity != item.Continuity {
		t.Fatal("native logical configuration identity followed the underlying device name")
	}
	native.Interfaces[0].Runtime = nil
	down := projectOpenWrtInventory(native, kernel)
	if down.Interfaces[0].Continuity != item.Continuity || down.Interfaces[0].Interface.Link != domain.InventoryLinkUnknown || down.Interfaces[0].Interface.MTU != 0 {
		t.Fatal("missing runtime disappeared or retained invented running state")
	}
	kernel.BootID = "later-boot"
	if projectOpenWrtInventory(native, kernel).Interfaces[0].Continuity == item.Continuity {
		t.Fatal("reusable UCI name claimed continuity across a kernel restart")
	}
}

func TestOpenWrtWireGuardEvidenceNeedsOneActiveLogicalInterface(t *testing.T) {
	kernel := NativeInventoryCensus{Interfaces: []NativeInventoryInterface{{Interface: domain.InventoryInterface{
		NativeName: "wg0", WireGuard: &domain.InventoryWireGuardInterface{},
	}}}}
	logical := openwrt.InventoryInterface{Name: "office", ConfigurationID: "network/office", Runtime: &openwrt.NetworkInterface{
		Section: "office", L3Device: "wg0", Protocol: "wireguard", Up: true, Available: true,
	}}
	native := openwrt.NativeInventory{Interfaces: []openwrt.InventoryInterface{logical}}
	if got := projectOpenWrtInventory(native, kernel); got.Interfaces[0].Interface.WireGuard == nil {
		t.Fatal("an active declared interface lost its native WireGuard evidence")
	}
	native.Interfaces = append(native.Interfaces, openwrt.InventoryInterface{Name: "alias", Runtime: logical.Runtime})
	for _, item := range projectOpenWrtInventory(native, kernel).Interfaces {
		if item.Interface.WireGuard != nil {
			t.Fatal("two netifd interfaces sharing a device must not claim exclusive WireGuard identity")
		}
	}
}
