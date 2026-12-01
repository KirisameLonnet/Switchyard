//go:build freebsd

package main

import (
	"context"
	"encoding/json"
	"io"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/agent"
	"switchyard/internal/domain"
)

func nativeInventoryInspectionConfig(raw json.RawMessage) (json.RawMessage, error) { return raw, nil }

func runNodeOPNsenseInventory(args []string, out io.Writer) error {
	return runNodeNativeInventory("node-opnsense-inventory", args, out)
}

func nativeInventoryCollector(command string, _ domain.NodeRecoveryScope, raw []byte) (domain.InventorySourceKind, v1.InventorySourceKind, func(context.Context) (agent.NativeInventoryCensus, error), error) {
	var collector agent.OPNsenseInventoryCollector
	if command != "node-opnsense-inventory" {
		return "", 0, nil, agent.ErrInventoryReporter
	}
	if err := decodeInventoryCollector(raw, &collector); err != nil {
		return "", 0, nil, err
	}
	return domain.InventoryOPNsenseConfigd, v1.InventorySourceKind_INVENTORY_SOURCE_KIND_OPNSENSE_CONFIGD, collector.Collect, nil
}
