//go:build linux

package main

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"syscall"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/agent"
	"switchyard/internal/domain"
)

func nativeInventoryInspectionConfig(raw json.RawMessage) (json.RawMessage, error) {
	var collector agent.LinuxInventoryCollector
	if err := decodeInventoryCollector(raw, &collector); err != nil {
		return nil, err
	}
	if collector.NamespaceDevice == 0 && collector.NamespaceInode == 0 {
		state, err := os.Stat("/proc/self/ns/net")
		if err != nil {
			return nil, err
		}
		native, ok := state.Sys().(*syscall.Stat_t)
		if !ok {
			return nil, agent.ErrInventoryReporter
		}
		collector.NamespaceDevice = uint64(native.Dev)
		collector.NamespaceInode = native.Ino
	}
	return json.Marshal(collector)
}

func runNodeLinuxInventory(args []string, out io.Writer) error {
	return runNodeNativeInventory("node-linux-inventory", args, out)
}
func runNodeOpenWrtInventory(args []string, out io.Writer) error {
	return runNodeNativeInventory("node-openwrt-inventory", args, out)
}

type openWrtInventoryConfig struct {
	agent.LinuxInventoryCollector
	PreparedPolicy *domain.OpenWrtPolicyPreparation `json:"preparedPolicy,omitempty"`
}

func nativeInventoryCollector(command string, scope domain.NodeRecoveryScope, raw []byte) (domain.InventorySourceKind, v1.InventorySourceKind, func(context.Context) (agent.NativeInventoryCensus, error), error) {
	switch command {
	case "node-linux-inventory":
		var collector agent.LinuxInventoryCollector
		if err := decodeInventoryCollector(raw, &collector); err != nil {
			return "", 0, nil, err
		}
		if mesh := collector.MeshDeployment; mesh != nil {
			lease := mesh.Leases.Prerouting
			if lease.TenantID != scope.TenantID || lease.NodeID != scope.NodeID || lease.Namespace != scope.NamespaceID ||
				lease.Device != collector.NamespaceDevice || lease.Inode != collector.NamespaceInode {
				collector.MeshDeployment = nil
			}
		}
		return domain.InventoryLinuxNetlink, v1.InventorySourceKind_INVENTORY_SOURCE_KIND_LINUX_NETLINK, collector.Collect, nil
	case "node-openwrt-inventory":
		var config openWrtInventoryConfig
		if err := decodeInventoryCollector(raw, &config); err != nil {
			return "", 0, nil, err
		}
		collector := agent.OpenWrtInventoryCollector{Linux: config.LinuxInventoryCollector, PreparedPolicy: config.PreparedPolicy}
		return domain.InventoryOpenWrtNetifd, v1.InventorySourceKind_INVENTORY_SOURCE_KIND_OPENWRT_NETIFD, collector.Collect, nil
	default:
		return "", 0, nil, agent.ErrInventoryReporter
	}
}
