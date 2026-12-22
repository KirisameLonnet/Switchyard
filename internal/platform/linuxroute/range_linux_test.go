//go:build linux

package linuxroute

import (
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"
	"switchyard/internal/inventory"
)

func TestStableGatewayPrefixesAllowsDynamicLocalHostIP(t *testing.T) {
	prefix := netip.MustParsePrefix
	defaultRoute := inventory.LocalRoute{
		Family:        "ipv4",
		Destination:   prefix("0.0.0.0/0"),
		Table:         10001,
		Type:          unix.RTN_UNICAST,
		Protocol:      unix.RTPROT_STATIC,
		Scope:         unix.RT_SCOPE_LINK,
		OutputIfIndex: 251,
	}
	wanLocal := inventory.LocalRoute{
		Family:        "ipv4",
		Destination:   prefix("101.94.165.225/32"),
		Table:         unix.RT_TABLE_LOCAL,
		Type:          unix.RTN_LOCAL,
		Protocol:      unix.RTPROT_KERNEL,
		Scope:         unix.RT_SCOPE_HOST,
		OutputIfIndex: 251,
		// decodeLocalRoute sets Unsupported=true for RTN_LOCAL.
		Unsupported: true,
	}
	nonLoopback := map[uint32]bool{6: true, 251: true, 254: true}
	broadSet := []netip.Prefix{prefix("1.1.8.0/24"), prefix("101.94.164.0/23")}

	if !stableGatewayPrefixes([]inventory.LocalRoute{defaultRoute, wanLocal}, broadSet, defaultRoute, unix.RTPROT_STATIC, nonLoopback) {
		t.Fatal("expected dynamic non-loopback WAN /32 in RT_TABLE_LOCAL inside broader prefix to be allowed")
	}

	// Exact /32 destination targeting the router's own local IP must still fail.
	exactHostSet := []netip.Prefix{prefix("101.94.165.225/32")}
	if stableGatewayPrefixes([]inventory.LocalRoute{defaultRoute, wanLocal}, exactHostSet, defaultRoute, unix.RTPROT_STATIC, nonLoopback) {
		t.Fatal("expected exact /32 destination overlapping local IP to be rejected")
	}

	// Loopback /32 (not in nonLoopback) must still fail.
	loopbackLocal := wanLocal
	loopbackLocal.OutputIfIndex = 1
	if stableGatewayPrefixes([]inventory.LocalRoute{defaultRoute, loopbackLocal}, broadSet, defaultRoute, unix.RTPROT_STATIC, nonLoopback) {
		t.Fatal("expected loopback local /32 overlapping prefix set to be rejected")
	}

	// Non-host RT_TABLE_LOCAL subnet (e.g. AnyIP /24) must still fail.
	anyIPSubnet := wanLocal
	anyIPSubnet.Destination = prefix("101.94.165.0/24")
	if stableGatewayPrefixes([]inventory.LocalRoute{defaultRoute, anyIPSubnet}, broadSet, defaultRoute, unix.RTPROT_STATIC, nonLoopback) {
		t.Fatal("expected non-host RT_TABLE_LOCAL subnet to be rejected")
	}

	// Broadcast route in RT_TABLE_LOCAL must still fail.
	broadcastLocal := wanLocal
	broadcastLocal.Type = unix.RTN_BROADCAST
	if stableGatewayPrefixes([]inventory.LocalRoute{defaultRoute, broadcastLocal}, broadSet, defaultRoute, unix.RTPROT_STATIC, nonLoopback) {
		t.Fatal("expected RTN_BROADCAST in RT_TABLE_LOCAL to be rejected")
	}

	// Manually added static route in RT_TABLE_LOCAL must still fail.
	staticLocal := wanLocal
	staticLocal.Protocol = unix.RTPROT_STATIC
	if stableGatewayPrefixes([]inventory.LocalRoute{defaultRoute, staticLocal}, broadSet, defaultRoute, unix.RTPROT_STATIC, nonLoopback) {
		t.Fatal("expected non-kernel RT_TABLE_LOCAL route to be rejected")
	}

	// Competing unicast route in the leased table must still fail.
	competing := inventory.LocalRoute{
		Family:        "ipv4",
		Destination:   prefix("101.94.165.0/24"),
		Table:         10001,
		Type:          unix.RTN_UNICAST,
		Protocol:      unix.RTPROT_STATIC,
		Scope:         unix.RT_SCOPE_LINK,
		OutputIfIndex: 254,
	}
	if stableGatewayPrefixes([]inventory.LocalRoute{defaultRoute, wanLocal, competing}, broadSet, defaultRoute, unix.RTPROT_STATIC, nonLoopback) {
		t.Fatal("expected competing route in leased table to be rejected")
	}

	// IPv6 kernel local /128 uses RT_SCOPE_UNIVERSE on Linux.
	defaultV6 := inventory.LocalRoute{
		Family:        "ipv6",
		Destination:   prefix("::/0"),
		Table:         10001,
		Type:          unix.RTN_UNICAST,
		Protocol:      unix.RTPROT_STATIC,
		Scope:         unix.RT_SCOPE_UNIVERSE,
		OutputIfIndex: 251,
	}
	wanLocalV6 := inventory.LocalRoute{
		Family:        "ipv6",
		Destination:   prefix("240e:1234::1/128"),
		Table:         unix.RT_TABLE_LOCAL,
		Type:          unix.RTN_LOCAL,
		Protocol:      unix.RTPROT_KERNEL,
		Scope:         unix.RT_SCOPE_UNIVERSE,
		OutputIfIndex: 251,
		Unsupported:   true,
	}
	broadSetV6 := []netip.Prefix{prefix("240e:1234::/48")}
	if !stableGatewayPrefixes([]inventory.LocalRoute{defaultV6, wanLocalV6}, broadSetV6, defaultV6, unix.RTPROT_STATIC, nonLoopback) {
		t.Fatal("expected dynamic non-loopback WAN /128 in RT_TABLE_LOCAL inside broader IPv6 prefix to be allowed")
	}
}

func TestStableGatewayRangeWithLocalIfs(t *testing.T) {
	prefix := netip.MustParsePrefix
	addr := netip.MustParseAddr
	defaultRoute := inventory.LocalRoute{
		Family:        "ipv4",
		Destination:   prefix("0.0.0.0/0"),
		Table:         10001,
		Type:          unix.RTN_UNICAST,
		Protocol:      unix.RTPROT_STATIC,
		Scope:         unix.RT_SCOPE_LINK,
		OutputIfIndex: 251,
	}
	wanLocal := inventory.LocalRoute{
		Family:        "ipv4",
		Destination:   prefix("101.94.165.225/32"),
		Table:         unix.RT_TABLE_LOCAL,
		Type:          unix.RTN_LOCAL,
		Protocol:      unix.RTPROT_KERNEL,
		Scope:         unix.RT_SCOPE_HOST,
		OutputIfIndex: 251,
		Unsupported:   true,
	}
	nonLoopback := map[uint32]bool{251: true}

	if !stableGatewayRangeWithLocalIfs([]inventory.LocalRoute{defaultRoute, wanLocal}, addr("101.94.164.0"), addr("101.94.165.255"), defaultRoute, unix.RTPROT_STATIC, nonLoopback) {
		t.Fatal("expected non-loopback kernel local /32 strictly inside range to be allowed")
	}
	if stableGatewayRangeWithLocalIfs([]inventory.LocalRoute{defaultRoute, wanLocal}, addr("101.94.165.225"), addr("101.94.165.225"), defaultRoute, unix.RTPROT_STATIC, nonLoopback) {
		t.Fatal("expected single-host range targeting local IP to be rejected")
	}
	if stableGatewayRangeWithLocalIfs([]inventory.LocalRoute{defaultRoute, wanLocal}, addr("101.94.165.225"), addr("101.94.165.255"), defaultRoute, unix.RTPROT_STATIC, nonLoopback) {
		t.Fatal("expected range starting at local IP to be rejected")
	}
}
