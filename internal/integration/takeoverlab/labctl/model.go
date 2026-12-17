//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"strings"
)

// Topology is the declarative replica definition. It mirrors the pristine
// native objects recorded on 2026-12-10 (exit TUNs, DNS chain, marks and
// tables, WG peers, eBGP, route-to) with placeholder addresses only.
type Topology struct {
	Version         int          `json:"version"`
	RuntimeDir      string       `json:"runtimeDir"`
	NamespacePrefix string       `json:"namespacePrefix"`
	Switches        []Switch     `json:"switches"`
	Nodes           []Node       `json:"nodes"`
	Exits           []Exit       `json:"exits"`
	Routes          []Route      `json:"routes"`
	RouteTables     []RouteTable `json:"routeTables"`
	Rules           []Rule       `json:"rules"`
	Firewall        []Firewall   `json:"firewall"`
	Services        []Service    `json:"services"`
	Birds           []Bird       `json:"birds"`
	Wireguard       []Wireguard  `json:"wireguard"`
	Netem           []Netem      `json:"netem"`
	Pings           []Ping       `json:"pings"`
	DNSProbes       []DNSProbe   `json:"dnsProbes"`
	Guests          []Guest      `json:"guests"`
	// runtimeKeys is populated before guests are configured and is never
	// serialised as part of the declarative document.
	runtimeKeys  *wireguardKeys
	runtimeSeeds map[string]*seedDisk
	GuestChecks  []GuestCheck `json:"guestChecks"`
}

// GuestCheck asserts something only the guest firmware can answer.
type GuestCheck struct {
	Guest   string `json:"guest"`
	Name    string `json:"name"`
	Command string `json:"command"`
	Want    string `json:"want"`
	Note    string `json:"note"`
}

type Switch struct {
	Name   string `json:"name"`
	Bridge string `json:"bridge"`
}

type Node struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
	// Guest names the virtual machine that provides this node instead of a
	// namespace created by the driver.
	Guest   string            `json:"guest"`
	Ifaces  []Iface           `json:"ifaces"`
	Sysctls map[string]string `json:"sysctls"`
}

type Iface struct {
	Name   string   `json:"name"`
	Type   string   `json:"type"`
	Addr   []string `json:"addr"`
	MTU    int      `json:"mtu"`
	Local  string   `json:"local"`
	Remote string   `json:"remote"`
	Peer   string   `json:"peer"`
}

type Exit struct {
	Name      string `json:"name"`
	Profile   string `json:"profile"`
	Node      string `json:"node"`
	Interface string `json:"interface"`
	Backend   string `json:"backend"`
	Identity  string `json:"identity"`
	Target    string `json:"target"`
	// InitiallyDown leaves the backend unreachable after up while the TUN link
	// stays UP, which is the steady state of two exits on the field router.
	InitiallyDown bool `json:"initiallyDown"`
}

type Route struct {
	Node  string   `json:"node"`
	Table string   `json:"table"`
	Args  []string `json:"args"`
}

// RouteTable names a routing table in the guest's rt_tables, as the field router does.
type RouteTable struct {
	Node string `json:"node"`
	ID   int    `json:"id"`
	Name string `json:"name"`
}

type Rule struct {
	Node string   `json:"node"`
	Args []string `json:"args"`
}

type FwSet struct {
	Name     string   `json:"name"`
	Elements []string `json:"elements"`
}

type FwChain struct {
	Name     string   `json:"name"`
	Type     string   `json:"type"`
	Hook     string   `json:"hook"`
	Priority int      `json:"priority"`
	Rules    []string `json:"rules"`
}

type Firewall struct {
	Node   string    `json:"node"`
	Table  string    `json:"table"`
	Sets   []FwSet   `json:"sets"`
	Chains []FwChain `json:"chains"`
}

type Record struct {
	Name    string `json:"name"`
	Address string `json:"address"`
}

type Service struct {
	Kind     string   `json:"kind"`
	Name     string   `json:"name"`
	Node     string   `json:"node"`
	Listen   string   `json:"listen"`
	Identity string   `json:"identity"`
	Records  []Record `json:"records"`
	Upstream string   `json:"upstream"`
	Direct   string   `json:"direct"`
	Suffixes []string `json:"suffixes"`
	Deny     []string `json:"deny"`
	Args     []string `json:"args"`
}

type Bird struct {
	Node         string   `json:"node"`
	RouterID     string   `json:"routerID"`
	LocalAddress string   `json:"localAddress"`
	LocalAS      int      `json:"localAS"`
	Neighbor     string   `json:"neighbor"`
	NeighborAS   int      `json:"neighborAS"`
	StaticRoutes []string `json:"staticRoutes"`
}

type WGPeer struct {
	Name       string   `json:"name"`
	AllowedIPs []string `json:"allowedIPs"`
	Endpoint   string   `json:"endpoint"`
	Keepalive  int      `json:"keepalive"`
	// PeerRef names another declared WireGuard endpoint as node:interface, so
	// both sides use each other's real public key. Without it a fresh key pair
	// stands in for an external client such as a wg-portal peer.
	PeerRef string `json:"peerRef"`
}

type Wireguard struct {
	Node       string   `json:"node"`
	Interface  string   `json:"interface"`
	Addresses  []string `json:"addresses"`
	ListenPort int      `json:"listenPort"`
	Inert      int      `json:"inert"`
	Routes     []string `json:"routes"`
	Peers      []WGPeer `json:"peers"`
}

type Netem struct {
	Node    string `json:"node"`
	Iface   string `json:"iface"`
	DelayMs int    `json:"delayMs"`
}

type Ping struct {
	From string `json:"from"`
	To   string `json:"to"`
	Note string `json:"note"`
}

type DNSProbe struct {
	Node   string `json:"node"`
	Server string `json:"server"`
	Name   string `json:"name"`
	Want   string `json:"want"`
	Status string `json:"status"`
	Note   string `json:"note"`
}

// Node returns a node by name.
func (t *Topology) NodeByName(name string) *Node {
	for i := range t.Nodes {
		if t.Nodes[i].Name == name {
			return &t.Nodes[i]
		}
	}
	return nil
}

// AllNames lists every namespace the topology creates.
func (t *Topology) AllNames() []string {
	names := make([]string, 0, len(t.Switches)+len(t.Nodes))
	for _, s := range t.Switches {
		names = append(names, s.Name)
	}
	for _, n := range t.Nodes {
		names = append(names, n.Name)
	}
	return names
}

func (t *Topology) isSwitch(name string) bool {
	for _, s := range t.Switches {
		if s.Name == name {
			return true
		}
	}
	return false
}

// Load decodes and validates a topology document.
func Load(data []byte) (*Topology, error) {
	var t Topology
	if err := json.Unmarshal(data, &t); err != nil {
		return nil, fmt.Errorf("decode topology: %w", err)
	}
	if err := t.Validate(); err != nil {
		return nil, err
	}
	return &t, nil
}

func LoadFile(path string) (*Topology, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Load(data)
}

// Validate rejects definitions the driver cannot materialize. It is pure and
// safe to call without root.
func (t *Topology) Validate() error {
	if t.Version != 1 {
		return fmt.Errorf("unsupported topology version %d", t.Version)
	}
	if t.RuntimeDir == "" || !strings.HasPrefix(t.RuntimeDir, "/") {
		return fmt.Errorf("runtimeDir must be an absolute path")
	}
	if t.NamespacePrefix == "" {
		return fmt.Errorf("namespacePrefix must be set")
	}
	seen := map[string]bool{}
	for _, name := range t.AllNames() {
		if name == "" || strings.ContainsAny(name, " /:") {
			return fmt.Errorf("invalid name %q", name)
		}
		if seen[name] {
			return fmt.Errorf("duplicate name %q", name)
		}
		seen[name] = true
	}
	for _, s := range t.Switches {
		if s.Bridge == "" {
			return fmt.Errorf("switch %s has no bridge", s.Name)
		}
	}
	peers := map[string]bool{}
	for _, n := range t.Nodes {
		local := map[string]bool{}
		for _, i := range n.Ifaces {
			if local[i.Name] {
				return fmt.Errorf("node %s: duplicate interface %s", n.Name, i.Name)
			}
			local[i.Name] = true
			switch i.Type {
			case "veth", "gre", "wireguard", "dummy":
			default:
				return fmt.Errorf("node %s interface %s: unknown type %q", n.Name, i.Name, i.Type)
			}
			for _, a := range i.Addr {
				if _, err := netip.ParsePrefix(a); err != nil {
					return fmt.Errorf("node %s interface %s: bad address %q: %w", n.Name, i.Name, a, err)
				}
			}
			if i.Type == "gre" {
				if i.Local == "" || i.Remote == "" {
					return fmt.Errorf("node %s interface %s: GRE needs local and remote", n.Name, i.Name)
				}
				if _, err := netip.ParseAddr(i.Local); err != nil {
					return fmt.Errorf("node %s interface %s: bad GRE local: %w", n.Name, i.Name, err)
				}
				if _, err := netip.ParseAddr(i.Remote); err != nil {
					return fmt.Errorf("node %s interface %s: bad GRE remote: %w", n.Name, i.Name, err)
				}
			}
			if i.Peer != "" {
				peerNode, peerIface, ok := strings.Cut(i.Peer, ":")
				if !ok {
					return fmt.Errorf("node %s interface %s: peer must be node:iface", n.Name, i.Name)
				}
				if !seen[peerNode] {
					return fmt.Errorf("node %s interface %s: unknown peer node %s", n.Name, i.Name, peerNode)
				}
				if peerNode == n.Name {
					return fmt.Errorf("node %s interface %s: peer in same node", n.Name, i.Name)
				}
				key := peerNode + ":" + peerIface
				if peers[key] {
					return fmt.Errorf("peer %s linked twice", key)
				}
				peers[key] = true
				if t.isSwitch(peerNode) {
					if peerIface == "" {
						return fmt.Errorf("node %s interface %s: empty switch port", n.Name, i.Name)
					}
				} else if p := t.NodeByName(peerNode); p == nil || !hasIface(p, peerIface) {
					return fmt.Errorf("node %s interface %s: peer %s has no interface %s", n.Name, i.Name, peerNode, peerIface)
				}
			}
		}
	}
	for _, e := range t.Exits {
		node := t.NodeByName(e.Node)
		backend := t.NodeByName(e.Backend)
		if node == nil || backend == nil {
			return fmt.Errorf("exit %s references unknown node", e.Name)
		}
		if !hasIface(node, e.Interface) {
			return fmt.Errorf("exit %s: %s has no interface %s", e.Name, e.Node, e.Interface)
		}
		if !hasIface(backend, e.Interface) {
			return fmt.Errorf("exit %s: backend %s has no interface %s", e.Name, e.Backend, e.Interface)
		}
		if e.Profile == "" || e.Identity == "" {
			return fmt.Errorf("exit %s needs profile and identity", e.Name)
		}
	}
	for _, r := range t.Routes {
		if t.NodeByName(r.Node) == nil {
			return fmt.Errorf("route for unknown node %s", r.Node)
		}
		if len(r.Args) == 0 {
			return fmt.Errorf("route for %s has no arguments", r.Node)
		}
	}
	for _, rt := range t.RouteTables {
		if t.NodeByName(rt.Node) == nil || rt.ID <= 0 || rt.Name == "" {
			return fmt.Errorf("route table %q needs a known node, a positive id and a name", rt.Name)
		}
	}
	for _, r := range t.Rules {
		if t.NodeByName(r.Node) == nil {
			return fmt.Errorf("rule for unknown node %s", r.Node)
		}
		if len(r.Args) == 0 {
			return fmt.Errorf("rule for %s has no arguments", r.Node)
		}
	}
	for _, f := range t.Firewall {
		if t.NodeByName(f.Node) == nil {
			return fmt.Errorf("firewall for unknown node %s", f.Node)
		}
		if f.Table == "" {
			return fmt.Errorf("firewall on %s has no table", f.Node)
		}
		for _, c := range f.Chains {
			if c.Name == "" || c.Hook == "" {
				return fmt.Errorf("firewall %s on %s: chain needs name and hook", f.Table, f.Node)
			}
		}
		for _, s := range f.Sets {
			if s.Name == "" {
				return fmt.Errorf("firewall %s on %s: set needs a name", f.Table, f.Node)
			}
		}
	}
	for _, s := range t.Services {
		if t.NodeByName(s.Node) == nil {
			return fmt.Errorf("service %s: unknown node %s", s.Name, s.Node)
		}
		if s.Name == "" {
			return fmt.Errorf("service on %s has no name", s.Node)
		}
		switch s.Kind {
		case "echo", "zone", "forward", "gate", "dnsmasq":
		default:
			return fmt.Errorf("service %s: unknown kind %q", s.Name, s.Kind)
		}
		if s.Kind != "dnsmasq" && s.Listen == "" {
			return fmt.Errorf("service %s: missing listen address", s.Name)
		}
		for _, r := range s.Records {
			if _, err := netip.ParseAddr(r.Address); err != nil {
				return fmt.Errorf("service %s record %s: %w", s.Name, r.Name, err)
			}
		}
		if s.Kind == "echo" && s.Identity == "" {
			return fmt.Errorf("service %s: echo needs an identity", s.Name)
		}
	}
	for _, b := range t.Birds {
		if t.NodeByName(b.Node) == nil {
			return fmt.Errorf("bird for unknown node %s", b.Node)
		}
		if b.RouterID == "" || b.Neighbor == "" || b.LocalAS == 0 || b.NeighborAS == 0 {
			return fmt.Errorf("bird on %s is missing addressing", b.Node)
		}
	}
	for _, w := range t.Wireguard {
		if t.NodeByName(w.Node) == nil {
			return fmt.Errorf("wireguard for unknown node %s", w.Node)
		}
		if !hasIface(t.NodeByName(w.Node), w.Interface) {
			return fmt.Errorf("wireguard %s on %s: interface not declared", w.Interface, w.Node)
		}
		if w.ListenPort < 1 || w.ListenPort > 65535 {
			return fmt.Errorf("wireguard %s on %s: bad port", w.Interface, w.Node)
		}
		for _, p := range w.Peers {
			if p.Name == "" || len(p.AllowedIPs) == 0 {
				return fmt.Errorf("wireguard %s on %s: peer needs name and allowed IPs", w.Interface, w.Node)
			}
			if p.PeerRef != "" {
				node, iface, ok := strings.Cut(p.PeerRef, ":")
				if !ok {
					return fmt.Errorf("wireguard %s on %s: peerRef must be node:interface", w.Interface, w.Node)
				}
				if node == w.Node && iface == w.Interface {
					return fmt.Errorf("wireguard %s on %s: peerRef points at itself", w.Interface, w.Node)
				}
				target := t.NodeByName(node)
				if target == nil || !hasIface(target, iface) {
					return fmt.Errorf("wireguard %s on %s: peerRef %s is not declared", w.Interface, w.Node, p.PeerRef)
				}
				found := false
				for _, other := range t.Wireguard {
					if other.Node == node && other.Interface == iface {
						found = true
					}
				}
				if !found {
					return fmt.Errorf("wireguard %s on %s: peerRef %s has no declared section", w.Interface, w.Node, p.PeerRef)
				}
			}
			if _, err := netip.ParsePrefix(p.AllowedIPs[0]); err != nil {
				return fmt.Errorf("wireguard %s on %s: bad allowed IP: %w", w.Interface, w.Node, err)
			}
		}
	}
	for _, p := range t.Pings {
		if t.NodeByName(p.From) == nil {
			return fmt.Errorf("ping %s -> %s references unknown node", p.From, p.To)
		}
		if _, err := netip.ParseAddr(p.To); err != nil {
			return fmt.Errorf("ping target %q: %w", p.To, err)
		}
	}
	for _, p := range t.DNSProbes {
		if t.NodeByName(p.Node) == nil {
			return fmt.Errorf("dns probe on unknown node %s", p.Node)
		}
		if p.Server == "" || p.Name == "" {
			return fmt.Errorf("dns probe %s: needs server and name", p.Name)
		}
		if p.Want != "" {
			if _, err := netip.ParseAddr(p.Want); err != nil {
				return fmt.Errorf("dns probe %s: bad expected address", p.Name)
			}
		}
	}
	guestNodes := map[string]bool{}
	for _, g := range t.Guests {
		if t.NodeByName(g.Node) == nil {
			return fmt.Errorf("guest %s replaces unknown node %s", g.Name, g.Node)
		}
		if guestNodes[g.Node] {
			return fmt.Errorf("node %s replaced by two guests", g.Node)
		}
		guestNodes[g.Node] = true
		if g.Product == "" || g.Version == "" || g.Image == "" || len(g.ImageSHA256) != 64 || len(g.ArchiveSHA256) != 64 {
			return fmt.Errorf("guest %s needs product, version, image and both digests", g.Name)
		}
		if g.MemoryMB < 128 || g.MemoryMB > 4096 {
			return fmt.Errorf("guest %s memory out of range", g.Name)
		}
		if g.ManagementNIC && len(g.NICs) == 0 {
			return fmt.Errorf("guest %s wants a management NIC but has no replica NICs", g.Name)
		}
		if len(g.NICs) == 0 {
			return fmt.Errorf("guest %s has no NICs", g.Name)
		}
		for _, nic := range g.NICs {
			if !t.isSwitch(nic.Namespace) {
				return fmt.Errorf("guest %s NIC target %s is not a switch", g.Name, nic.Namespace)
			}
		}
	}
	for _, n := range t.Nodes {
		if n.Guest != "" && !guestNodes[n.Name] {
			return fmt.Errorf("node %s references undeclared guest %s", n.Name, n.Guest)
		}
	}
	for _, c := range t.GuestChecks {
		found := false
		for _, g := range t.Guests {
			if g.Name == c.Guest {
				found = true
			}
		}
		if !found {
			return fmt.Errorf("guest check %s references unknown guest %s", c.Name, c.Guest)
		}
	}
	for _, n := range t.Netem {
		node := t.NodeByName(n.Node)
		if node == nil || !hasIface(node, n.Iface) {
			return fmt.Errorf("netem references unknown %s:%s", n.Node, n.Iface)
		}
		if n.DelayMs < 0 {
			return fmt.Errorf("netem %s:%s: negative delay", n.Node, n.Iface)
		}
	}
	return nil
}

func hasIface(n *Node, name string) bool {
	if n == nil {
		return false
	}
	for _, i := range n.Ifaces {
		if i.Name == name {
			return true
		}
	}
	return false
}

// Guest declares a QEMU virtual machine that provides one replica node with the
// firmware under test instead of a namespace stand-in.
type Guest struct {
	Name string `json:"name"`
	Node string `json:"node"`
	// Product and Version must match what the guest reports.
	Product string `json:"product"`
	Version string `json:"version"`
	// Image, ImageSHA256 and ImageKind describe the verified base disk.
	Image         string `json:"image"`
	ImageSHA256   string `json:"imageSHA256"`
	DownloadURL   string `json:"downloadURL"`
	ArchiveSHA256 string `json:"archiveSHA256"`
	ImageKind     string `json:"imageKind"`
	DiskSize      string `json:"diskSize"`
	// Payloads are directories of extracted package trees copied to the guest.
	Payloads []string `json:"payloads"`
	// ManagementNIC attaches a user-mode (slirp) NIC so the guest reaches
	// the official update mirrors. Only the one-time preparation guest that builds
	// the upgraded OPNsense image uses it; replica guests never carry it.
	ManagementNIC bool `json:"managementNIC"`
	// baseOverride replaces the image the overlay is layered on; only the
	// one-time upgrade preparation sets it.
	baseOverride string
	// UpgradeTo is the exact release the guest must reach on first boot. Empty
	// keeps the image version.
	UpgradeTo string       `json:"upgradeTo"`
	MemoryMB  int          `json:"memoryMB"`
	CPUs      int          `json:"cpus"`
	Machine   string       `json:"machine"`
	NICs      []GuestNIC   `json:"nics"`
	Console   GuestConsole `json:"console"`
	Config    GuestConfig  `json:"config"`
}

type GuestNIC struct {
	Namespace string `json:"namespace"`
	Interface string `json:"interface"`
}

type GuestConsole struct {
	Login    string `json:"login"`
	Password string `json:"password"`
	Prompt   string `json:"prompt"`
}

type GuestConfig struct {
	Scripts []GuestStep `json:"scripts"`
}

type GuestStep struct {
	Name    string   `json:"name"`
	Lines   []string `json:"lines"`
	Timeout int      `json:"timeout"`
}
