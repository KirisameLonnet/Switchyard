package inventory

import (
	"encoding/base64"
	"net/netip"
	"slices"
	"strings"
	"switchyard/internal/domain"
	"testing"
	"time"
)

func mapPrefixes(t *testing.T, values map[string]string) map[string][]netip.Prefix {
	t.Helper()
	result := map[string][]netip.Prefix{}
	for name, value := range values {
		p, err := netip.ParsePrefix(value)
		if err != nil {
			t.Fatal(err)
		}
		result[name] = []netip.Prefix{p}
	}
	return result
}

func TestNativeClientEvidenceStaysWithinIngressAndKeepsConflicts(t *testing.T) {
	rows, err := MergeClientEvidence([]string{"lan0", "lan1"}, []ClientEvidence{
		{Interface: "lan0", Address: "192.0.2.10", MAC: "02:00:00:00:00:01", Source: "neighbor-v4"},
		{Interface: "lan1", Address: "192.0.2.10", MAC: "02:00:00:00:00:01", Source: "neighbor-v4"},
		{Interface: "wan", Address: "198.51.100.1", MAC: "02:00:00:00:00:03", Source: "neighbor-v4"},
	}, []ClientEvidence{{Interface: "lan0", Address: "192.0.2.10", MAC: "02:00:00:00:00:02", Hostname: "new-lease", Source: "dhcp-v4"}}, nil, nil, time.Now())
	if err != nil || len(rows) != 3 {
		t.Fatalf("expected two scoped clients and conflicting lease, got %v %v", rows, err)
	}
	for _, row := range rows {
		if row.Interface == "lan0" && (row.Client.State != "conflict" || row.Client.Visibility != domain.SubjectVisibilityUnknown) {
			t.Fatal("ARP and DHCP disagreement was hidden")
		}
		if row.Interface == "lan1" && row.Client.Visibility != domain.SubjectIndividual {
			t.Fatal("conflict leaked across ingress points")
		}
	}
}

func TestWireGuardClientMappingDoesNotInventDevicesBehindAPeer(t *testing.T) {
	a := base64.StdEncoding.EncodeToString(append([]byte{1}, make([]byte, 31)...))
	b := base64.StdEncoding.EncodeToString(append([]byte{2}, make([]byte, 31)...))
	now := time.Unix(1700000100, 0)
	rows, err := MergeClientEvidence([]string{"wg-clients"}, nil, nil, []byte("wg-clients\t"+a+"\t10.0.0.2/32,2001:db8::2/128\nwg-clients\t"+b+"\t10.1.0.0/24\nwg-site\t"+a+"\t0.0.0.0/0\n"), []byte("wg-clients\t"+a+"\t1700000050\nwg-clients\t"+b+"\t0\n"), now)
	if err != nil || len(rows) != 2 {
		t.Fatalf("peer mapping: %v %v", rows, err)
	}
	for _, row := range rows {
		if row.Client.LocalKey == a && (row.Client.Visibility != domain.SubjectIndividual || row.Client.State != "recent-handshake" || len(row.Client.Addresses) != 2) {
			t.Fatal("host mapping lost its native evidence")
		}
		if row.Client.LocalKey == b && (row.Client.Visibility != domain.SubjectAggregate || row.Client.State != "configured") {
			t.Fatal("routed peer prefix was expanded into fictional clients")
		}
	}
}

func TestDnsmasqDUIDExpiryAndOverlappingIngressAddresses(t *testing.T) {
	raw := []byte("duid 00:01:00:01:11:22:33:44\n1700001000 02:00:00:00:00:01 192.0.2.10 active *\n1699999999 02:00:00:00:00:02 192.0.2.11 expired *\n")
	interfaces, err := ParseDnsmasqClientLeases(raw, mapPrefixes(t, map[string]string{"lan0": "192.0.2.0/24"}), time.Unix(1700000000, 0))
	if err != nil || len(interfaces) != 1 || interfaces[0].Hostname != "active" {
		t.Fatalf("native lease format: %v %v", interfaces, err)
	}
	ambiguous, err := ParseDnsmasqClientLeases(raw, mapPrefixes(t, map[string]string{"lan0": "192.0.2.0/24", "lan1": "192.0.2.0/24"}), time.Unix(1700000000, 0))
	if err != nil || len(ambiguous) != 0 {
		t.Fatal("ambiguous DHCP lease was assigned by map iteration order")
	}
}

func TestLinuxARPIncompleteEntriesAreNotClients(t *testing.T) {
	rows, err := ParseLinuxClientARP([]byte("IP address HW type Flags HW address Mask Device\n192.0.2.10 0x1 0x2 02:00:00:00:00:01 * lan0\n192.0.2.11 0x1 0x0 00:00:00:00:00:00 * lan0\n"))
	if err != nil || len(rows) != 1 || !strings.HasSuffix(rows[0].Address, ".10") {
		t.Fatalf("neighbor evidence: %v %v", rows, err)
	}
}

func TestLinuxNDPProjectsDualStackClientsWithoutStaticOrLinkLocalEntries(t *testing.T) {
	neighbors, err := ParseLinuxClientNDP([]byte(`[
		{"dst":"2001:db8::10","dev":"lan0","lladdr":"02:00:00:00:00:01","state":["REACHABLE"]},
		{"dst":"2001:db8::10","dev":"lan1","lladdr":"02:00:00:00:00:01","state":["STALE"]},
		{"dst":"2001:db8::11","dev":"lan0","lladdr":"02:00:00:00:00:01","state":["PERMANENT"]},
		{"dst":"2001:db8::12","dev":"lan0","state":["INCOMPLETE"]},
		{"dst":"2001:db8::13","dev":"lan0","lladdr":"02:00:00:00:00:01","state":["REACHABLE"],"proxy":true},
		{"dst":"fe80::10","dev":"lan0","lladdr":"02:00:00:00:00:01","state":["STALE"]}
	]`), "")
	if err != nil || len(neighbors) != 2 {
		t.Fatalf("IPv6 neighbor evidence: %v, %v", neighbors, err)
	}
	neighbors = append(neighbors, ClientEvidence{Interface: "lan0", Address: "192.0.2.10", MAC: "02:00:00:00:00:01", Source: "neighbor-v4"})
	rows, err := MergeClientEvidence([]string{"lan0", "lan1"}, neighbors, nil, nil, nil, time.Now())
	if err != nil || len(rows) != 2 || rows[0].Interface != "lan0" || rows[1].Interface != "lan1" ||
		!slices.Equal(rows[0].Client.Addresses, []string{"192.0.2.10/32", "2001:db8::10/128"}) ||
		!slices.Equal(rows[0].Client.Sources, []string{"neighbor-v4", "neighbor-v6"}) ||
		!slices.Equal(rows[1].Client.Addresses, []string{"2001:db8::10/128"}) {
		t.Fatalf("dual-stack evidence was lost or leaked across ingress: %v, %v", rows, err)
	}
}

func TestLinuxNDPProjectsInterfaceFilteredOpenWrtNeighbors(t *testing.T) {
	// ip -6 -j neigh show dev eth2 omits dev on this OpenWrt image.
	raw := []byte(`[
		{"dst":"fd26:3bf4:c004:0:e93:feff:fe81:0","lladdr":"0c:93:fe:81:00:00","state":["STALE"]},
		{"dst":"fd00:64:10::15","lladdr":"0c:93:fe:81:00:00","state":["STALE"]}
	]`)
	rows, err := ParseLinuxClientNDP(raw, "eth2")
	if err != nil || len(rows) != 2 || rows[0].Interface != "eth2" || rows[1].Interface != "eth2" ||
		rows[0].Address != "fd26:3bf4:c004:0:e93:feff:fe81:0" || rows[1].Address != "fd00:64:10::15" {
		t.Fatalf("scoped OpenWrt neighbor output: %v, %v", rows, err)
	}
	rows, err = ParseLinuxClientNDP(raw, "")
	if err != nil || len(rows) != 0 {
		t.Fatalf("accepted neighbors without an interface scope: %v, %v", rows, err)
	}
}

func TestLinuxNDPInterfaceFilterPreservesNeighborValidation(t *testing.T) {
	rows, err := ParseLinuxClientNDP([]byte(`[
		{"dst":"192.0.2.10","lladdr":"02:00:00:00:00:01","state":["STALE"]},
		{"dst":"fe80::10","lladdr":"02:00:00:00:00:01","state":["STALE"]},
		{"dst":"2001:db8::10","lladdr":"bad-mac","state":["STALE"]},
		{"dst":"2001:db8::11","lladdr":"02:00:00:00:00:01","state":["FAILED"]},
		{"dst":"2001:db8::12","lladdr":"02:00:00:00:00:01","state":["STALE"],"proxy":true},
		{"dst":"2001:db8::13","dev":"","lladdr":"02:00:00:00:00:01","state":["STALE"]},
		{"dst":"2001:db8::14","dev":null,"lladdr":"02:00:00:00:00:01","state":["STALE"]},
		{"dst":"2001:db8::15","dev":"eth3","lladdr":"02:00:00:00:00:01","state":["STALE"]}
	]`), "eth2")
	if err != nil || len(rows) != 1 || rows[0].Interface != "eth3" {
		t.Fatalf("scoped parsing accepted malformed rows or changed an explicit interface: %v, %v", rows, err)
	}
}
