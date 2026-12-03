package domain

import (
	"net/netip"
	"testing"
)

func TestOPNsenseMeshProbeMatchesOnlyTheInstalledPass(t *testing.T) {
	probe := OPNsenseMeshProbe{Source: OPNsensePolicySource{SubjectID: "device", InterfaceKey: "lan", Device: "vtnet2",
		Source: netip.MustParsePrefix("10.64.20.11/32")}, ExitKey: "opt4", ExitDevice: "wg2",
		Gateway: netip.MustParseAddr("10.67.1.2"), Destination: netip.MustParseAddr("203.0.113.10"), Protocol: 6, Port: 80}
	rule := OPNsensePolicyRule{Action: ActionRoute, SubjectID: probe.Source.SubjectID, InterfaceKey: "lan", Device: "vtnet2",
		Source: probe.Source.Source, Destinations: []netip.Prefix{netip.PrefixFrom(probe.Destination, 32)},
		Protocol: new(uint8(6)), Ports: &PortRange{First: 80, Last: 80},
		Gateway: &OPNsenseGateway{InterfaceKey: probe.ExitKey, Device: probe.ExitDevice, NextHop: probe.Gateway}}
	if !probe.MatchesRule(rule) {
		t.Fatal("the same packet and next hop must refresh the installed rule")
	}
	probe.Port = 443
	if probe.MatchesRule(rule) {
		t.Fatal("another service cannot use the installed rule's proof")
	}
}
