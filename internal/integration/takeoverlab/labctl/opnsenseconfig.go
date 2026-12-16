//go:build linux

package main

import (
	"fmt"
	"strings"
)

// opnsenseDefaultRootHash is the bcrypt hash of the publicly documented factory
// password "opnsense". The replica console login uses it; no real credential
// is ever rendered.
const opnsenseDefaultRootHash = "$2y$10$YRVoF4SgskIsrXOvOQjGieB9XqHPRra9R7d80B3BZdbY/j21TwBfS"

func splitCIDR(cidr string) (string, string) {
	addr, bits, _ := strings.Cut(cidr, "/")
	return addr, bits
}

// renderOPNsenseConfig renders the sanitized lab config.xml that the firmware's
// own importer reads from the seed disk at first boot. It carries the interface
// assignment and addressing, the LXC gateway with its native route-to rule, the
// untranslated LAN-to-LXC pass and Unbound forwarding to the dorm router. All
// addresses come from the documentation ranges of the topology.
func renderOPNsenseConfig(t *Topology, n Node, g Guest) string {
	dev := map[string]string{}
	for i, nic := range g.NICs {
		dev[nic.Interface] = opnsenseNIC(i)
	}
	ifaceAddr := func(name string) (string, string) {
		for _, i := range n.Ifaces {
			if i.Name == name && len(i.Addr) > 0 {
				return splitCIDR(i.Addr[0])
			}
		}
		return "", ""
	}
	wanIP, wanBits := ifaceAddr("wan")
	lanIP, lanBits := ifaceAddr("lan")
	wanGW, lxcGW := "", ""
	for _, r := range nodeRoutes(t, n.Name) {
		if len(r.Args) == 5 && r.Args[0] == "default" {
			switch r.Args[4] {
			case "wan":
				wanGW = r.Args[2]
			case "lan":
				lxcGW = r.Args[2]
			}
		}
	}
	var dns []string
	for _, s := range nodeServices(t, n.Name, "forward") {
		host, _, _ := strings.Cut(s.Upstream, ":")
		dns = append(dns, host)
	}
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	w(`<?xml version="1.0"?>`)
	w(`<opnsense>`)
	w(`  <theme>opnsense</theme>`)
	w(`  <system>`)
	w(`    <serialspeed>115200</serialspeed>`)
	w(`    <primaryconsole>serial</primaryconsole>`)
	w(`    <secondaryconsole>video</secondaryconsole>`)
	w(`    <optimization>normal</optimization>`)
	w(`    <hostname>%s</hostname>`, strings.TrimSuffix(strings.Split(g.Console.Prompt, "@")[1], ":~ #"))
	w(`    <domain>internal</domain>`)
	w(`    <dnsallowoverride>0</dnsallowoverride>`)
	for _, d := range dns {
		w(`    <dnsserver>%s</dnsserver>`, d)
	}
	w(`    <group uuid="9387fee2-1634-447d-8003-0ae00c1aaf2e">`)
	w(`      <gid>1999</gid><name>admins</name><scope>system</scope><description>System Administrators</description><priv>page-all</priv><member>0</member><source_networks/>`)
	w(`    </group>`)
	w(`    <user uuid="1b7932e4-9ca1-4b4e-b7ca-aea75c94b077">`)
	w(`      <uid>0</uid><name>root</name><disabled>0</disabled><scope>system</scope><expires/><authorizedkeys/><otp_seed/><shell/>`)
	w(`      <password>%s</password>`, opnsenseDefaultRootHash)
	w(`      <pwd_changed_at/><landing_page/><comment/><email/><apikeys/><priv/><language/><descr>System Administrator</descr><dashboard/>`)
	w(`    </user>`)
	w(`    <timezone>Etc/UTC</timezone>`)
	w(`    <webgui><protocol>https</protocol></webgui>`)
	w(`    <disablenatreflection>yes</disablenatreflection>`)
	w(`    <usevirtualterminal>1</usevirtualterminal>`)
	w(`    <ssh><group>admins</group></ssh>`)
	w(`  </system>`)
	w(`  <interfaces>`)
	w(`    <wan>`)
	w(`      <enable>1</enable><if>%s</if><descr>WAN</descr><ipaddr>%s</ipaddr><subnet>%s</subnet><gateway>WAN_GW</gateway>`, dev["wan"], wanIP, wanBits)
	w(`      <blockpriv>0</blockpriv><blockbogons>0</blockbogons>`)
	w(`    </wan>`)
	w(`    <lan>`)
	w(`      <enable>1</enable><if>%s</if><descr>LAN</descr><ipaddr>%s</ipaddr><subnet>%s</subnet>`, dev["lan"], lanIP, lanBits)
	w(`    </lan>`)
	w(`    <lo0>`)
	w(`      <internal_dynamic>1</internal_dynamic><descr>Loopback</descr><enable>1</enable><if>lo0</if><ipaddr>127.0.0.1</ipaddr><ipaddrv6>::1</ipaddrv6><subnet>8</subnet><subnetv6>128</subnetv6><type>none</type><virtual>1</virtual>`)
	w(`    </lo0>`)
	w(`  </interfaces>`)
	w(`  <gateways>`)
	w(`    <gateway_item><interface>wan</interface><gateway>%s</gateway><name>WAN_GW</name><weight>1</weight><ipprotocol>inet</ipprotocol><interval/><defaultgw>1</defaultgw><descr>company WAN upstream</descr><monitor_disable>1</monitor_disable></gateway_item>`, wanGW)
	w(`    <gateway_item><interface>lan</interface><gateway>%s</gateway><name>LXC110_GW</name><weight>1</weight><ipprotocol>inet</ipprotocol><interval/><descr>LXC 110 egress gateway</descr><monitor_disable>1</monitor_disable></gateway_item>`, lxcGW)
	w(`  </gateways>`)
	w(`  <nat><outbound><mode>disabled</mode></outbound></nat>`)
	w(`  <filter>`)
	w(`    <rule><type>pass</type><ipprotocol>inet</ipprotocol><descr>LAN to LXC 110 subnet stays untranslated and unrouted</descr><interface>lan</interface><quick>1</quick>`)
	w(`      <source><network>lan</network></source><destination><network>lan</network></destination></rule>`)
	w(`    <rule><type>pass</type><ipprotocol>inet</ipprotocol><descr>default route-to LXC 110</descr><interface>lan</interface><gateway>LXC110_GW</gateway>`)
	w(`      <source><network>lan</network></source><destination><any/></destination></rule>`)
	w(`  </filter>`)
	w(`  <OPNsense>`)
	w(`    <unboundplus version="1.0.15">`)
	w(`      <general><enabled>1</enabled><port>53</port><active_interface>lan</active_interface><local_zone_type>transparent</local_zone_type></general>`)
	w(`      <acls><default_action>allow</default_action></acls>`)
	w(`      <forwarding><enabled>1</enabled></forwarding>`)
	w(`    </unboundplus>`)
	w(`  </OPNsense>`)
	w(`</opnsense>`)
	return b.String()
}

func opnsenseWANGateway(t *Topology, node string) string {
	for _, r := range nodeRoutes(t, node) {
		if len(r.Args) == 5 && r.Args[0] == "default" && r.Args[4] == "wan" {
			return r.Args[2]
		}
	}
	return ""
}
