//go:build linux

package openwrt

import (
	"net/netip"
	"strings"
	"testing"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func TestOpenWrtPolicyRemovalRejectsResidualPolicyAtReadback(t *testing.T) {
	model := compiler.OpenWrtPolicyModel{OwnerTenant: "tenant", NodeID: "node", NamespaceID: "root", Distribution: "ImmortalWrt",
		SystemVersion: "24.10.4", Target: "x86/64", NFTVersion: "1.1.1",
		Lease: domain.OpenWrtForwardLease{LeaseID: "clients", NetworkInterface: "lan"}, RemovalOf: strings.Repeat("a", 64),
		Scope: &domain.LinuxBlockScope{SchemaVersion: domain.LinuxBlockScopeVersion, InternetDestinations: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
			InternalDestinations: []netip.Prefix{}, ManagementDestinations: []netip.Prefix{}},
		ForwardingBaseDigest: strings.Repeat("b", 64), ClassifierBaseDigest: strings.Repeat("c", 64)}
	program, err := compiler.CompileOpenWrtPolicyProgram(model.OwnerTenant, domain.Policy{Default: &domain.Action{Kind: domain.ActionBlock}}, model)
	if err != nil {
		t.Fatal(err)
	}
	parse := func(name, rules string) fw4ChainDump {
		t.Helper()
		raw := []byte(`{"nftables":[{"metainfo":{}},{"chain":{"family":"inet","table":"fw4","name":"` + name + `"}}` + rules + `]}`)
		dump, _, err := parseManagedFW4Chain(raw, name)
		if err != nil {
			t.Fatal(err)
		}
		return dump
	}
	forward, classifier := parse("swy_clients", ""), parse("swy_clients_cls", "")
	for range 2 {
		if err := verifyPolicyProgram(program, forward, classifier); err != nil {
			t.Fatal("repeat readback did not recognize the retained empty hooks", err)
		}
	}
	stale := parse("swy_clients_cls", `,{"rule":{"family":"inet","table":"fw4","chain":"swy_clients_cls","expr":[]}}`)
	if err := verifyPolicyProgram(program, forward, stale); err == nil {
		t.Fatal("a remaining classification rule was accepted as removed")
	}
}
