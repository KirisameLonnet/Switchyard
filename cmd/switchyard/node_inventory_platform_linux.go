//go:build linux

package main

import (
	"context"
	"io"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/agent"
	"switchyard/internal/domain"
)

func runNodeLinuxInventory(args []string, out io.Writer) error {
	return runNodeNativeInventory("node-linux-inventory", args, out)
}
func runNodeOpenWrtInventory(args []string, out io.Writer) error {
	return runNodeNativeInventory("node-openwrt-inventory", args, out)
}

func nativeInventoryCollector(command string, _ domain.NodeRecoveryScope, raw []byte) (domain.InventorySourceKind, v1.InventorySourceKind, func(context.Context) (agent.NativeInventoryCensus, error), error) {
	var collector agent.LinuxInventoryCollector
	if err := decodeInventoryCollector(raw, &collector); err != nil {
		return "", 0, nil, err
	}
	switch command {
	case "node-linux-inventory":
		return domain.InventoryLinuxNetlink, v1.InventorySourceKind_INVENTORY_SOURCE_KIND_LINUX_NETLINK, collector.Collect, nil
	case "node-openwrt-inventory":
		return domain.InventoryOpenWrtNetifd, v1.InventorySourceKind_INVENTORY_SOURCE_KIND_OPENWRT_NETIFD, (agent.OpenWrtInventoryCollector{Linux: collector}).Collect, nil
	default:
		return "", 0, nil, agent.ErrInventoryReporter
	}
}
