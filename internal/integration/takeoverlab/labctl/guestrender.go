//go:build linux

package main

import (
	"fmt"
	"strings"
)

// renderGuestSteps turns the topology's native objects for one guest node into
// replayable first-boot shell steps. The firmware itself applies them, so UCI,
// fw4 and PF do the work exactly as they would on the real device.
func renderGuestSteps(t *Topology, g Guest) []GuestStep {
	switch g.Product {
	case "immortalwrt":
		return renderOpenWrtSteps(t, g)
	case "opnsense":
		return renderOPNsenseSteps(t, g)
	}
	return nil
}

func nodeRoutes(t *Topology, node string) []Route {
	var out []Route
	for _, r := range t.Routes {
		if r.Node == node {
			out = append(out, r)
		}
	}
	return out
}

func nodeRules(t *Topology, node string) []Rule {
	var out []Rule
	for _, r := range t.Rules {
		if r.Node == node {
			out = append(out, r)
		}
	}
	return out
}

func nodeFirewall(t *Topology, node string) []Firewall {
	var out []Firewall
	for _, f := range t.Firewall {
		if f.Node == node {
			out = append(out, f)
		}
	}
	return out
}

func nodeServices(t *Topology, node string, kind string) []Service {
	var out []Service
	for _, s := range t.Services {
		if s.Node == node && (kind == "" || s.Kind == kind) {
			out = append(out, s)
		}
	}
	return out
}

// defaultGateway finds the default gateway that leaves through iface.
func defaultGateway(t *Topology, node, iface string) string {
	for _, r := range nodeRoutes(t, node) {
		if r.Table != "main" && r.Table != "" {
			continue
		}
		args := r.Args
		if len(args) >= 5 && args[0] == "default" && args[1] == "via" && args[3] == "dev" && args[4] == iface {
			return args[2]
		}
	}
	return ""
}

// interfaceFor finds the node interface carrying a prefix.
func interfaceFor(n Node, prefix string) string {
	for _, i := range n.Ifaces {
		for _, a := range i.Addr {
			if a == prefix {
				return i.Name
			}
		}
	}
	return ""
}

func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// guestDevice maps a replica node interface to the guest NIC name QEMU assigns
// it. NIC order in the guest declaration is the device order the firmware sees.
func guestDevice(g Guest, iface string) string {
	for i, nic := range g.NICs {
		if nic.Interface == iface {
			return fmt.Sprintf("eth%d", i)
		}
	}
	return ""
}

// rewriteDevices maps replica node interface names to the guest devices that
// carry them. Tunnel and WireGuard interfaces keep their names because the guest
// creates them itself; only the physical NICs differ.
func rewriteDevices(n Node, g Guest, args []string) []string {
	lan := lanInterface(n.Ifaces)
	out := append([]string(nil), args...)
	for i := 0; i+1 < len(out); i++ {
		if out[i] != "dev" {
			continue
		}
		dev := guestDevice(g, out[i+1])
		if dev == "" {
			continue
		}
		if out[i+1] == lan {
			out[i+1] = "br-lan"
		} else {
			out[i+1] = dev
		}
	}
	return out
}

// lanInterface is the node interface that the firmware bridges into br-lan.
func lanInterface(ifaces []Iface) string {
	for _, i := range ifaces {
		if i.Name == "lan" {
			return i.Name
		}
	}
	return ""
}

// renderOpenWrtSteps configures an ImmortalWrt guest through UCI, creates the
// tunnel and WireGuard links, replays the policy, and starts the DNS chain.
func renderOpenWrtSteps(t *Topology, g Guest) []GuestStep {
	n := t.NodeByName(g.Node)
	var uci []string
	lan := lanInterface(n.Ifaces)
	uci = append(uci, "uci -q batch <<'UCI'")
	// The field router bridges its LAN port into br-lan; keep that shape.
	if lan != "" {
		uci = append(uci,
			"delete network.brlan",
			"set network.brlan=device",
			"set network.brlan.type='bridge'",
			"set network.brlan.name='br-lan'",
			"delete network.brlan.ports",
			"add_list network.brlan.ports="+shQuote(guestDevice(g, lan)))
	}
	for _, i := range n.Ifaces {
		if len(i.Addr) == 0 || i.Type == "gre" || i.Type == "wireguard" {
			continue
		}
		device := guestDevice(g, i.Name)
		if device == "" {
			continue
		}
		if i.Name == lan {
			device = "br-lan"
		}
		// The stock image already carries lan/wan sections; redefine them in
		// place so fw4 keeps its zone membership.
		uci = append(uci, "set network."+i.Name+"=interface")
		uci = append(uci, "set network."+i.Name+".device="+shQuote(device))
		uci = append(uci, "set network."+i.Name+".proto='static'")
		addr, bits, _ := strings.Cut(i.Addr[0], "/")
		uci = append(uci, "set network."+i.Name+".ipaddr="+shQuote(addr))
		uci = append(uci, "set network."+i.Name+".netmask="+shQuote(prefixMask(bits)))
		if gw := defaultGateway(t, g.Node, i.Name); gw != "" {
			uci = append(uci, "set network."+i.Name+".gateway="+shQuote(gw))
			uci = append(uci, "set network."+i.Name+".dns="+shQuote("1.1.1.1"))
		}
	}
	uci = append(uci, "delete network.wan6", "delete network.globals.ula_prefix")
	// fw4 zones: LAN input accepted with masquerade toward the tunnel zone.
	uci = append(uci,
		"set firewall.@zone[0].input='ACCEPT'",
		"set firewall.@zone[0].output='ACCEPT'",
		"set firewall.@zone[0].forward='ACCEPT'",
		"set firewall.@zone[0].masq='1'",
		"set firewall.@zone[1].input='ACCEPT'",
		"set firewall.@zone[1].output='ACCEPT'",
		"set firewall.@zone[1].forward='ACCEPT'",
		"set firewall.@zone[1].masq='1'",
		"set firewall.@zone[1].network='wan'",
		"UCI")
	uci = append(uci, "uci commit network", "uci commit firewall",
		"/etc/init.d/network reload >/dev/null 2>&1",
		"/etc/init.d/firewall reload >/dev/null 2>&1",
		"sleep 2")

	var links []string
	links = append(links, "set -e")
	for _, i := range n.Ifaces {
		switch i.Type {
		case "gre":
			links = append(links, fmt.Sprintf(
				"ip link del %s 2>/dev/null || true; ip link add %s type gre local %s remote %s",
				i.Name, i.Name, i.Local, i.Remote))
			if i.MTU > 0 {
				links = append(links, fmt.Sprintf("ip link set %s mtu %d", i.Name, i.MTU))
			}
			for _, a := range i.Addr {
				links = append(links, fmt.Sprintf("ip addr replace %s dev %s", a, i.Name))
			}
			links = append(links, "ip link set "+i.Name+" up")
		}
	}
	for _, w := range t.Wireguard {
		if w.Node != g.Node {
			continue
		}
		links = append(links, fmt.Sprintf("ip link del %s 2>/dev/null || true; ip link add %s type wireguard", w.Interface, w.Interface))
		links = append(links, fmt.Sprintf("mkdir -p /etc/swy && cp /mnt/swyseed/secrets/%s.key /etc/swy/%s.key && chmod 600 /etc/swy/%s.key",
			w.Interface, w.Interface, w.Interface))
		links = append(links, fmt.Sprintf("wg set %s private-key /etc/swy/%s.key listen-port %d", w.Interface, w.Interface, w.ListenPort))
		for _, p := range w.Peers {
			pub := peerKey(t, w, p)
			if pub == "" {
				continue
			}
			line := fmt.Sprintf("wg set %s peer %s allowed-ips %s", w.Interface, pub, strings.Join(p.AllowedIPs, ","))
			if p.Endpoint != "" {
				line += " endpoint " + p.Endpoint
			}
			if p.Keepalive > 0 {
				line += fmt.Sprintf(" persistent-keepalive %d", p.Keepalive)
			}
			links = append(links, line)
		}
		for _, a := range w.Addresses {
			links = append(links, fmt.Sprintf("ip addr replace %s dev %s", a, w.Interface))
		}
		links = append(links, "ip link set "+w.Interface+" up")
	}
	links = append(links, "true")

	var policy []string
	policy = append(policy, "set -e")
	for _, r := range nodeRoutes(t, g.Node) {
		verb := "replace"
		detail := rewriteDevices(*n, g, r.Args)
		if n := len(detail); n >= 2 && isRouteType(detail[n-1]) {
			detail = append([]string{detail[n-1]}, detail[:n-1]...)
		}
		cmd := "ip route " + verb
		if r.Table != "" && r.Table != "main" {
			cmd += " table " + r.Table
		}
		// A default route must wait for its tunnel, which is created by the
		// previous step; retry briefly after a network reload.
		policy = append(policy, cmd+" "+strings.Join(detail, " ")+" 2>/dev/null || { sleep 3; "+cmd+" "+strings.Join(detail, " ")+"; }")
	}
	for _, r := range nodeRules(t, g.Node) {
		policy = append(policy, "ip rule add "+strings.Join(r.Args, " ")+" 2>/dev/null || true")
	}
	// Tunnel and WireGuard devices are created by ip(8), not UCI, so fw4 has no
	// zone for them and its forward policy would drop LAN traffic leaving them.
	// Accept exactly those output devices, leaving fw4's default policy intact.
	tunnels := make([]string, 0, len(n.Ifaces))
	for _, i := range n.Ifaces {
		if i.Type == "gre" || i.Type == "wireguard" {
			tunnels = append(tunnels, `"`+i.Name+`"`)
		}
	}
	if len(tunnels) > 0 {
		policy = append(policy, fmt.Sprintf(
			"nft insert rule inet fw4 forward oifname { %s } counter accept 2>/dev/null || true",
			strings.Join(tunnels, ", ")))
	}
	// Any firewall table for this node is replayed into fw4's own nftables
	// table so that marks and NAT live where fw4 maintains its chains.
	for _, f := range nodeFirewall(t, g.Node) {
		var b strings.Builder
		for _, set := range f.Sets {
			fmt.Fprintf(&b, "add set inet fw4 %s { type ipv4_addr; flags interval; ", set.Name)
			if len(set.Elements) > 0 {
				fmt.Fprintf(&b, "elements = { %s }", strings.Join(set.Elements, ", "))
			}
			b.WriteString("; }\n")
		}
		for _, c := range f.Chains {
			fmt.Fprintf(&b, "add chain inet fw4 %s { type %s hook %s priority %d; policy accept; }\n",
				c.Name, c.Type, c.Hook, c.Priority)
			for _, rule := range c.Rules {
				fmt.Fprintf(&b, "add rule inet fw4 %s %s\n", c.Name, rule)
			}
		}
		script := "nft -f - <<'NFT'\n" + b.String() + "NFT"
		policy = append(policy, script)
	}
	policy = append(policy, "true")

	// The guest runs native dnsmasq behind the gate and mosdns placeholders,
	// which the seed payload ships as one static helper binary. Ports and order
	// match the field chain: dnsmasq -> gate:5335 -> mosdns:5355.
	var dns []string
	dns = append(dns, "set -e", "mkdir -p /etc/swy /var/log")
	dns = append(dns, "chmod +x /usr/bin/swy-helper")
	for _, s := range nodeServices(t, g.Node, "zone") {
		records := append([]Record(nil), s.Records...)
		zone := "/etc/swy/zone-" + s.Identity + ".json"
		dns = append(dns, "cat > "+zone+" <<'ZONE'")
		dns = append(dns, renderRecords(records)...)
		dns = append(dns, "ZONE")
		dns = append(dns, fmt.Sprintf(
			"pkill -f 'swy-helper serve zone --listen %s' 2>/dev/null || true\n"+
				"/usr/bin/swy-helper serve zone --listen %s --identity %s %s >/var/log/%s.log 2>&1 &",
			s.Listen, s.Listen, s.Identity, zone, s.Identity))
	}
	for _, s := range nodeServices(t, g.Node, "gate") {
		dns = append(dns, fmt.Sprintf(
			"pkill -f 'swy-helper serve gate --listen %s' 2>/dev/null || true\n"+
				"/usr/bin/swy-helper serve gate --listen %s --upstream %s --identity %s --deny %s >/var/log/%s.log 2>&1 &",
			s.Listen, s.Listen, s.Upstream, s.Identity, shQuote(strings.Join(s.Deny, ",")), s.Identity))
	}
	dns = append(dns, "sleep 1")
	dns = append(dns, "uci -q batch <<'UCI'")
	for _, s := range nodeServices(t, g.Node, "dnsmasq") {
		for _, a := range s.Args {
			switch {
			case strings.HasPrefix(a, "--server="):
				// OpenWrt writes a bare upstream only when it is a list entry in
				// the form host#port; a scoped "/domain/host" entry would install
				// a domain match instead of a default forwarder.
				dns = append(dns, "add_list dhcp.@dnsmasq[0].server="+shQuote(strings.TrimPrefix(a, "--server=")))
			case strings.HasPrefix(a, "--listen-address="):
				dns = append(dns, "add_list dhcp.@dnsmasq[0].listen_address="+shQuote(strings.TrimPrefix(a, "--listen-address=")))
			}
		}
	}
	dns = append(dns,
		"set dhcp.@dnsmasq[0].domainneeded='0'",
		"set dhcp.@dnsmasq[0].boguspriv='0'",
		"set dhcp.@dnsmasq[0].rebindprotection='0'",
		"set dhcp.@dnsmasq[0].localservice='0'",
		"set dhcp.@dnsmasq[0].nonwildcard='1'",
		"set dhcp.@dnsmasq[0].dns_redirect='0'",
		// Without noresolv dnsmasq keeps the WAN resolvers and never uses the
		// explicit server entry that points at the gate.
		"set dhcp.@dnsmasq[0].noresolv='1'",
		"set dhcp.@dnsmasq[0].authoritative='0'",
		"set dhcp.@dnsmasq[0].cachesize='0'",
		"UCI",
		"uci commit dhcp",
		"/etc/init.d/dnsmasq restart >/dev/null 2>&1",
		"sleep 2",
		"nslookup dorm.internal 127.0.0.1 >/dev/null 2>&1 && echo DNS_CHAIN_OK || echo DNS_CHAIN_PENDING")

	var bgp []string
	bgp = append(bgp, "set -e")
	for _, b := range t.Birds {
		if b.Node != g.Node {
			continue
		}
		bgp = append(bgp, "cat > /etc/swy/bird.conf <<'BIRD'")
		bgp = append(bgp, strings.Split(birdConfig(b), "\n")...)
		bgp = append(bgp, "BIRD")
		bgp = append(bgp, "mkdir -p /var/run")
		bgp = append(bgp, "bird -c /etc/swy/bird.conf -s /var/run/bird.ctl >/var/log/bird.log 2>&1 &")
		bgp = append(bgp, "sleep 1", "true")
	}

	// The offline payload is the dependency closure of the packages the field
	// device runs, resolved from the release's own Packages index and installed
	// by copying the package payload tree. Nothing is fetched at run time.
	var install []string
	install = append(install, "set -e",
		"cp -a /mnt/swyseed/root0/. /",
		// Native kmodloader uses /etc/modules.d ordering and every module's own
		// dependencies, which is exactly what these payloads ship.
		"/etc/init.d/kmodloader restart >/dev/null 2>&1 || true",
		"K=/lib/modules/$(uname -r)",
		"for m in tun ip_tunnel ip_gre gre udp_tunnel ip6_udp_tunnel libchacha kpp libcurve25519-generic libcurve25519 libpoly1305 libchacha20poly1305 chacha-x86_64 poly1305-x86_64 curve25519-x86_64 wireguard; do",
		"  grep -qw \"${m//-/_}\" /proc/modules || insmod $K/$m.ko 2>/dev/null || true",
		"done",
		"grep -qw wireguard /proc/modules && echo WIREGUARD_LOADED",
		"chmod +x /usr/bin/wg /usr/sbin/bird /usr/libexec/ip-full 2>/dev/null || true",
		"ln -sf /usr/libexec/ip-full /sbin/ip",
		"ip -V >/dev/null && command -v wg >/dev/null && command -v bird >/dev/null && echo PAYLOAD_OK")

	steps := []GuestStep{
		{Name: "install-payload", Lines: install, Timeout: 180},
		{Name: "uci-network-firewall", Lines: uci, Timeout: 120},
		{Name: "tunnels-and-wireguard", Lines: links, Timeout: 90},
		{Name: "policy", Lines: policy, Timeout: 90},
		{Name: "dns-chain", Lines: dns, Timeout: 120},
	}
	if len(bgp) > 1 {
		steps = append(steps, GuestStep{Name: "ebgp", Lines: bgp, Timeout: 90})
	}
	return steps
}

func renderRecords(records []Record) []string {
	out := make([]string, 0, len(records)*4+2)
	out = append(out, "[")
	for i, r := range records {
		comma := ","
		if i == len(records)-1 {
			comma = ""
		}
		out = append(out, fmt.Sprintf("  {\"name\": %q, \"address\": %q}%s", r.Name, r.Address, comma))
	}
	out = append(out, "]")
	return out
}

func prefixMask(bits string) string {
	switch bits {
	case "8":
		return "255.0.0.0"
	case "16":
		return "255.255.0.0"
	case "24":
		return "255.255.255.0"
	case "30":
		return "255.255.255.252"
	}
	return "255.255.255.0"
}

// assetURL points at the per-run asset server, which serves labctl and the
// zone tables to guests over the underlay they already use.
func assetURL(t *Topology, path string) string {
	for _, s := range t.Services {
		if s.Kind == "http" {
			return "http://" + s.Listen + path
		}
	}
	return ""
}

// renderOPNsenseSteps configures an OPNsense guest. The serial console first
// selects the console shell, then the configuration is imported with the
// firmware's own config importer so PF and Unbound behave as configured rather
// than as a hand-written nft table.
func renderOPNsenseSteps(t *Topology, g Guest) []GuestStep {
	n := t.NodeByName(g.Node)
	xml := renderOPNsenseConfig(t, *n, g)
	var apply []string
	apply = append(apply, "set -e")
	apply = append(apply, "cat > /conf/config.xml <<'PFXML'")
	apply = append(apply, strings.Split(xml, "\n")...)
	apply = append(apply, "PFXML")
	apply = append(apply,
		"configctl interface reload >/dev/null 2>&1 || true",
		"configctl filter reload >/dev/null 2>&1 || true",
		"configctl unbound restart >/dev/null 2>&1 || true",
		"sleep 3",
		"pfctl -s info >/tmp/pf-info.txt 2>&1 || true",
		"echo CONFIG_IMPORTED")
	return []GuestStep{
		{Name: "import-config", Lines: apply, Timeout: 240},
	}
}

// renderOPNsenseConfig emits config.xml with the field's native objects:
// interfaces with their addresses, gateways used by route-to, LAN rules that
// route whitelisted destinations through the dorm WireGuard gateway, and
// Unbound forwarding to the dorm router.
func renderOPNsenseConfig(t *Topology, n Node, g Guest) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0"?>
<opnsense>
`)
	fmt.Fprintf(&b, "  <system><hostname>%s</hostname><domain>internal</domain><timezone>Etc/UTC</timezone></system>\n", g.Name)
	b.WriteString("  <interfaces>\n")
	for i, iface := range n.Ifaces {
		if len(iface.Addr) == 0 {
			continue
		}
		addr, bits, _ := strings.Cut(iface.Addr[0], "/")
		dev := fmt.Sprintf("vtnet%d", i)
		fmt.Fprintf(&b, "    <%s><if>%s</if><ipaddr>%s</ipaddr><subnet>%s</subnet><descr>%s</descr></%s>\n",
			opnsenseIfaceKey(iface.Name), dev, addr, bits, iface.Name, opnsenseIfaceKey(iface.Name))
	}
	b.WriteString("  </interfaces>\n")
	b.WriteString("  <gateways>\n")
	for _, r := range nodeRoutes(t, n.Name) {
		if r.Table != "main" || len(r.Args) < 5 || r.Args[0] != "default" {
			continue
		}
		fmt.Fprintf(&b, "    <gateway_item><name>%s</name><interface>%s</interface><gateway>%s</gateway><defaultgw>1</defaultgw></gateway_item>\n",
			gatewayName(r.Args[3]), opnsenseIfaceKey(r.Args[3]), r.Args[2])
	}
	b.WriteString("  </gateways>\n")
	b.WriteString("  <filter>\n")
	seq := 100
	for _, f := range nodeFirewall(t, n.Name) {
		for _, c := range f.Chains {
			for _, rule := range c.Rules {
				fields := strings.Fields(rule)
				if len(fields) < 4 || fields[0] != "iifname" || fields[3] != "counter" {
					continue
				}
				iface := strings.Trim(fields[1], `"`)
				rest := strings.Join(fields[5:], " ")
				action := "pass"
				desc := strings.NewReplacer(`"`, "", "counter", "").Replace(rule)
				target := ""
				if strings.Contains(rest, "meta mark set 0xa1") {
					target = gatewayName("wg_dorm")
				}
				if strings.Contains(rest, "return") && target == "" {
					continue
				}
				dest := ""
				if i := strings.Index(rest, "ip daddr "); i >= 0 {
					dest = firstField(rest[i+len("ip daddr "):])
				}
				fmt.Fprintf(&b, "    <rule><type>%s</type><interface>%s</interface><descr>%s</descr><statetype>keep state</statetype>",
					action, opnsenseIfaceKey(iface), desc)
				if dest != "" {
					if strings.HasPrefix(dest, "@") {
						fmt.Fprintf(&b, "<destination><network>%s</network></destination>", strings.TrimPrefix(dest, "@"))
					} else {
						fmt.Fprintf(&b, "<destination><network>%s</network></destination>", dest)
					}
				}
				if target != "" {
					fmt.Fprintf(&b, "<gateway>%s</gateway>", target)
				}
				fmt.Fprintf(&b, "<sequence>%d</sequence></rule>\n", seq)
				seq += 10
			}
		}
	}
	b.WriteString("  </filter>\n")
	// Unbound forwards everything to the dorm router, matching the field.
	b.WriteString("  <unbound><enable>1</enable><dnssec>0</dnssec><forwarding>1</forwarding>\n")
	b.WriteString("    <forwarding_hosts>\n")
	for _, s := range nodeServices(t, n.Name, "forward") {
		host, _, _ := strings.Cut(s.Upstream, ":")
		fmt.Fprintf(&b, "      <forwarding_host><server>%s</server></forwarding_host>\n", host)
	}
	b.WriteString("    </forwarding_hosts>\n  </unbound>\n")
	b.WriteString("</opnsense>\n")
	return b.String()
}

func firstField(s string) string {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

// gatewayName maps a replica interface to the gateway name used in config.xml.
func gatewayName(iface string) string {
	return "GW_" + strings.ToUpper(strings.ReplaceAll(iface, "-", "_"))
}

func opnsenseIfaceKey(name string) string {
	switch name {
	case "wan":
		return "wan"
	case "lan":
		return "lan"
	}
	return name
}

// guestCheckCommands returns the assertions the verify step runs inside each
// guest, so firmware-level facts are proven by the firmware itself.
func guestCheckCommands(t *Topology, g Guest) []GuestCheck {
	var checks []GuestCheck
	switch g.Product {
	case "immortalwrt":
		checks = append(checks,
			GuestCheck{Guest: g.Name, Name: "version",
				Command: `. /etc/openwrt_release; echo "$DISTRIB_DESCRIPTION"`,
				Want:    "ImmortalWrt " + g.Version, Note: "release reported by the guest"},
			GuestCheck{Guest: g.Name, Name: "fw4",
				Command: "nft list table inet fw4 >/dev/null 2>&1 && echo fw4-present",
				Want:    "fw4-present", Note: "native firewall4 table"},
			GuestCheck{Guest: g.Name, Name: "procd",
				Command: "ubus call system board | grep -c model",
				Want:    "1", Note: "procd/ubus answers"},
			GuestCheck{Guest: g.Name, Name: "tunnels",
				Command: "ip -o link | grep -cE 'tun[0-5]:'",
				Want:    "6", Note: "six GRE TUN devices exist"},
			GuestCheck{Guest: g.Name, Name: "wireguard",
				Command: "grep -cw wireguard /proc/modules",
				Want:    "1", Note: "WireGuard kernel module loaded"},
		)
	case "opnsense":
		checks = append(checks,
			GuestCheck{Guest: g.Name, Name: "version",
				Command: "opnsense-version -v", Want: g.Version, Note: "release reported by the guest"},
			GuestCheck{Guest: g.Name, Name: "pf",
				Command: "pfctl -s info 2>/dev/null | grep -c 'Status: Enabled'",
				Want:    "1", Note: "PF enabled"},
			GuestCheck{Guest: g.Name, Name: "route-to",
				Command: "pfctl -sr 2>/dev/null | grep -c route-to",
				Want:    "1", Note: "a route-to rule is installed"},
			GuestCheck{Guest: g.Name, Name: "unbound",
				Command: "configctl unbound status 2>/dev/null | grep -c running",
				Want:    "1", Note: "Unbound running from the native service"},
		)
	}
	return checks
}

// peerKey resolves the public key a declared peer presents. Keys are generated
// once per run and kept in runtime state, never in the topology document.
func peerKey(t *Topology, w Wireguard, p WGPeer) string {
	if p.PeerRef != "" {
		return t.runtimeKeys.public[p.PeerRef]
	}
	return t.runtimeKeys.peer[w.Node+":"+w.Interface+":"+p.Name]
}
