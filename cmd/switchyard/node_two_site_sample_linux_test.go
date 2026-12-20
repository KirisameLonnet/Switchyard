//go:build linux

package main

import (
	"os"
	"path/filepath"
	"testing"
)

// The node sample lists both control planes and both authority keys. It is
// read through the same private-file reader the node uses.
func TestTwoSiteNodeSampleParses(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "deploy", "two-site", "node-egress-switch.json"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "node.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	var config nodeEgressSwitchConfig
	if !readNodeEgressSwitchConfig(path, &config) {
		t.Fatal("the two-site node sample is not a valid egress switch configuration")
	}
	addresses, err := config.Receipt.controlAddresses()
	if err != nil || len(addresses) != 2 {
		t.Fatalf("the sample must list both control planes: %v %v", addresses, err)
	}
	if len(config.authoritySigners()) != 2 {
		t.Fatal("the sample must trust both sites' authority keys")
	}
}

func TestOpenWrtSingleSiteEgressSwitchTemplateParses(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "deploy", "openwrt", "examples", "egress-switch-openwrt.json"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "egress-switch.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	var config nodeEgressSwitchConfig
	if !readNodeEgressSwitchConfig(path, &config) {
		t.Fatal("the OpenWrt single-site egress switch template is invalid")
	}
	if !config.OpenWrtPolicy || config.Executors.JournalDirectory != "" || config.NFTPath != "/usr/sbin/nft" {
		t.Fatalf("unexpected OpenWrt egress switch config: %+v", config)
	}
	addresses, err := config.Receipt.controlAddresses()
	if err != nil || len(addresses) != 1 || addresses[0] != "127.0.0.1:8446" {
		t.Fatalf("expected loopback control plane address, got %v %v", addresses, err)
	}
	if len(config.authoritySigners()) != 1 {
		t.Fatal("expected single authority key")
	}
}
