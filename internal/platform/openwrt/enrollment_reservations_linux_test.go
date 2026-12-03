package openwrt

import (
	"net/netip"
	"strings"
	"testing"
)

func TestEnrollmentReservationsRequireMatchingIPv6Declarations(t *testing.T) {
	firewall := []byte(`{"values":{
		"swy_forward_defs":{".name":"swy_forward_defs",".type":"include",".anonymous":false},
		"swy_forward_forward":{".name":"swy_forward_forward",".type":"include",".anonymous":false},
		"swy_forward_pre":{".name":"swy_forward_pre",".type":"include",".anonymous":false}
	}}`)
	network := `{"values":{
		"swy_policy_home6_lookup":{".name":"swy_policy_home6_lookup",".type":"rule6",".anonymous":false,"mark":"0x20000/0xff0000","priority":"80","lookup":"22006"},
		"swy_policy_home6_terminal":{".name":"swy_policy_home6_terminal",".type":"rule6",".anonymous":false,"mark":"0x20000/0xff0000","priority":"81","action":"unreachable"},
		"swy_policy_home6_route":{".name":"swy_policy_home6_route",".type":"route6",".anonymous":false,"interface":"tun2","target":"::/0","gateway":"fd00:19::10","table":"22006"}
	}}`
	attachment, routes, err := parseEnrollmentReservations(firewall, []byte(network))
	if err != nil || attachment != "forward" || len(routes) != 1 || routes[0].Gateway != netip.MustParseAddr("fd00:19::10") ||
		routes[0].Table != 22006 || routes[0].Sections.Terminal != "swy_policy_home6_terminal" {
		t.Fatalf("IPv6 route slot: %s %+v %v", attachment, routes, err)
	}
	for _, wrong := range []string{
		strings.Replace(network, `"rule6"`, `"rule"`, 1),
		strings.Replace(network, `"route6"`, `"route"`, 1),
		strings.Replace(network, `"::/0"`, `"0.0.0.0/0"`, 1),
		strings.Replace(network, `"fd00:19::10"`, `"::ffff:192.0.2.1"`, 1),
	} {
		if _, _, err := parseEnrollmentReservations(firewall, []byte(wrong)); err == nil {
			t.Fatalf("accepted inconsistent route slot: %s", wrong)
		}
	}
}
