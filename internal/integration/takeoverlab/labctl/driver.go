//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// up materializes the whole replica: namespaces, links, addresses, routing,
// firewall policy, netem shaping, services, WireGuard and BIRD.
func up(t *Topology) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("the replica driver needs root to create network namespaces")
	}
	if _, err := os.Stat(statePath(t.RuntimeDir)); err == nil {
		return fmt.Errorf("replica already exists in %s; run reset first", t.RuntimeDir)
	}
	for _, name := range t.AllNames() {
		if existsNamespace(t, name) {
			return fmt.Errorf("namespace %s already exists; run reset first", t.NamespacePrefix+"-"+name)
		}
	}
	if err := os.MkdirAll(t.RuntimeDir, 0o700); err != nil {
		return err
	}
	s := &State{Created: time.Now().UTC().Format(time.RFC3339), Prefix: t.NamespacePrefix,
		RuntimeDir: t.RuntimeDir, Wireguard: map[string]string{}}
	if len(t.Guests) > 0 {
		if err := verifyGuestImages(t); err != nil {
			return err
		}
		if err := qemuAvailable(); err != nil {
			return err
		}
	}
	for _, sw := range t.Switches {
		if err := createSwitch(t, sw); err != nil {
			return err
		}
		s.Namespaces = append(s.Namespaces, sw.Name)
	}
	for _, n := range t.Nodes {
		if n.Guest != "" {
			continue
		}
		if err := createNode(t, n); err != nil {
			return err
		}
		s.Namespaces = append(s.Namespaces, n.Name)
	}
	// A state file is written early so that a failed up can always be reset.
	if err := saveState(s); err != nil {
		return err
	}
	if err := connectLinks(t, s); err != nil {
		return err
	}
	keys, err := generateWireguardKeys(t)
	if err != nil {
		return err
	}
	t.runtimeKeys = keys
	s.WireguardPrivate = keys.private
	s.WireguardPublic = keys.public
	// Each guest gets its own seed disk: OPNsense imports the rendered
	// config.xml from it at boot, and ImmortalWrt runs its first-boot scripts.
	t.runtimeSeeds = map[string]*seedDisk{}
	for _, g := range t.Guests {
		steps := renderGuestSteps(t, g)
		payloads := resolvePayloads(g)
		if g.Product == "immortalwrt" {
			helper, err := stageHelper(t)
			if err != nil {
				return err
			}
			payloads = append(payloads, helper)
		}
		seed, err := buildSeedDisk(t, g, stepFiles(t, g, steps), payloads)
		if err != nil {
			return err
		}
		t.runtimeSeeds[g.Name] = seed
	}
	if err := startGuests(t, s); err != nil {
		return err
	}
	if err := applyAddresses(t); err != nil {
		return err
	}
	if err := configureWireguard(t, s, keys); err != nil {
		return err
	}
	if err := applyRoutes(t); err != nil {
		return err
	}
	if err := applyFirewall(t); err != nil {
		return err
	}
	if err := applyNetem(t); err != nil {
		return err
	}
	if err := startServices(t, s); err != nil {
		return err
	}
	if err := startBird(t, s); err != nil {
		return err
	}
	for _, e := range t.Exits {
		if e.InitiallyDown {
			if err := setExitDown(t, e, true); err != nil {
				return err
			}
			recordEvent(t, fmt.Sprintf("EXIT_DOWN %s backend=%s interface stays UP (initial state)", e.Name, e.Backend))
		}
	}
	saveState(s)
	return nil
}

func nsName(t *Topology, name string) string { return t.NamespacePrefix + "-" + name }

func existsNamespace(t *Topology, name string) bool {
	_, err := os.Stat(filepath.Join("/run/netns", nsName(t, name)))
	return err == nil
}

func createSwitch(t *Topology, sw Switch) error {
	ns := nsName(t, sw.Name)
	if err := mustRun("ip", "netns", "add", ns); err != nil {
		return err
	}
	if err := ipIn(ns, "link", "set", "lo", "up"); err != nil {
		return err
	}
	if err := ipIn(ns, "link", "add", sw.Bridge, "type", "bridge"); err != nil {
		return err
	}
	return ipIn(ns, "link", "set", sw.Bridge, "up")
}

func createNode(t *Topology, n Node) error {
	ns := nsName(t, n.Name)
	if err := mustRun("ip", "netns", "add", ns); err != nil {
		return err
	}
	if err := ipIn(ns, "link", "set", "lo", "up"); err != nil {
		return err
	}
	if err := ipIn(ns, "link", "set", "lo", "mtu", "65536"); err != nil {
		return err
	}
	for _, i := range n.Ifaces {
		switch i.Type {
		case "gre":
			if err := ipIn(ns, "link", "add", i.Name, "type", "gre", "local", i.Local, "remote", i.Remote); err != nil {
				return fmt.Errorf("node %s GRE %s: %w", n.Name, i.Name, err)
			}
			if i.MTU > 0 {
				if err := ipIn(ns, "link", "set", i.Name, "mtu", fmt.Sprint(i.MTU)); err != nil {
					return err
				}
			}
		case "wireguard":
			if err := ipIn(ns, "link", "add", i.Name, "type", "wireguard"); err != nil {
				return err
			}
			if i.MTU > 0 {
				if err := ipIn(ns, "link", "set", i.Name, "mtu", fmt.Sprint(i.MTU)); err != nil {
					return err
				}
			}
		case "dummy":
			if err := ipIn(ns, "link", "add", i.Name, "type", "dummy"); err != nil {
				return err
			}
		}
	}
	for key, value := range n.Sysctls {
		if _, err := command("ip", "netns", "exec", ns, "sysctl", "-qw", key+"="+value); err != nil {
			return fmt.Errorf("node %s sysctl %s: %w", n.Name, key, err)
		}
	}
	return nil
}

// connectLinks creates every veth pair exactly once. Pairs owned by a node are
// created when that node sorts before its peer, so the operation is
// deterministic and idempotent within a single up.
func connectLinks(t *Topology, s *State) error {
	for _, n := range t.Nodes {
		for _, i := range n.Ifaces {
			if i.Type != "veth" || i.Peer == "" {
				continue
			}
			if guestNodes(t)[n.Name] {
				continue
			}
			peerNode, peerIface, _ := strings.Cut(i.Peer, ":")
			if !t.isSwitch(peerNode) && n.Name > peerNode {
				continue
			}
			if err := createVeth(t, n.Name, i, peerNode, peerIface); err != nil {
				return err
			}
		}
	}
	return nil
}

func createVeth(t *Topology, node string, i Iface, peerNode, peerIface string) error {
	ns := nsName(t, node)
	peerNS := nsName(t, peerNode)
	if err := ipIn(ns, "link", "add", i.Name, "type", "veth", "peer", "name", peerIface); err != nil {
		return fmt.Errorf("veth %s:%s <-> %s:%s: %w", node, i.Name, peerNode, peerIface, err)
	}
	if i.MTU > 0 {
		if err := ipIn(ns, "link", "set", i.Name, "mtu", fmt.Sprint(i.MTU)); err != nil {
			return err
		}
		if err := ipIn(ns, "link", "set", peerIface, "mtu", fmt.Sprint(i.MTU)); err != nil {
			return err
		}
	}
	if err := ipIn(ns, "link", "set", i.Name, "up"); err != nil {
		return err
	}
	if err := ipIn(ns, "link", "set", peerIface, "netns", peerNS); err != nil {
		return fmt.Errorf("move %s to %s: %w", peerIface, peerNS, err)
	}
	if t.isSwitch(peerNode) {
		if err := ipIn(peerNS, "link", "set", peerIface, "master", switchBridge(t, peerNode)); err != nil {
			return err
		}
	}
	return ipIn(peerNS, "link", "set", peerIface, "up")
}

// applyAddresses assigns every declared address after all links exist and
// brings non-GRE links up. GRE and WireGuard links are already up.
// guestNodes returns the node names provided by virtual machines.
func guestNodes(t *Topology) map[string]bool {
	out := map[string]bool{}
	for _, g := range t.Guests {
		out[g.Node] = true
	}
	return out
}

// startGuests boots every virtual machine and attaches its TAPs.
func startGuests(t *Topology, s *State) error {
	if len(t.Guests) == 0 {
		return nil
	}
	logPath := filepath.Join(t.RuntimeDir, "guests.log")
	log, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer log.Close()
	for _, g := range t.Guests {
		if g.UpgradeTo != "" {
			if err := ensureUpgradedBase(t, g, log); err != nil {
				return err
			}
		}
		st, err := startGuest(t, g, s)
		if err != nil {
			return err
		}
		s.Guests = append(s.Guests, *st)
		if err := saveState(s); err != nil {
			return err
		}
		if err := attachGuestTaps(t, g, st); err != nil {
			return err
		}
		if err := configureGuest(t, g, st, log); err != nil {
			return err
		}
	}
	return nil
}

func applyAddresses(t *Topology) error {
	guests := guestNodes(t)
	for _, n := range t.Nodes {
		if guests[n.Name] {
			continue
		}
		ns := nsName(t, n.Name)
		for _, i := range n.Ifaces {
			if err := ipIn(ns, "link", "set", i.Name, "up"); err != nil {
				return err
			}
			for _, a := range i.Addr {
				if err := ipIn(ns, "addr", "replace", a, "dev", i.Name); err != nil {
					return fmt.Errorf("node %s address %s on %s: %w", n.Name, a, i.Name, err)
				}
			}
		}
	}
	return nil
}

func switchBridge(t *Topology, name string) string {
	for _, sw := range t.Switches {
		if sw.Name == name {
			return sw.Bridge
		}
	}
	return ""
}

// wireguardKeys holds the generated key material for every declared endpoint.
// Keys are generated once, before either side is configured, so namespaces and
// guests share the same public keys.
type wireguardKeys struct {
	private map[string]string
	public  map[string]string
	peer    map[string]string
}

func generateWireguardKeys(t *Topology) (*wireguardKeys, error) {
	k := &wireguardKeys{private: map[string]string{}, public: map[string]string{}, peer: map[string]string{}}
	for _, w := range t.Wireguard {
		out, err := command("wg", "genkey")
		if err != nil {
			return nil, err
		}
		priv := strings.TrimSpace(out)
		pub, err := piped(priv, "wg", "pubkey")
		if err != nil {
			return nil, err
		}
		key := w.Node + ":" + w.Interface
		k.private[key] = priv
		k.public[key] = strings.TrimSpace(pub)
		for _, p := range w.Peers {
			if p.PeerRef != "" {
				continue
			}
			peerOut, err := command("wg", "genkey")
			if err != nil {
				return nil, err
			}
			peerPriv := strings.TrimSpace(peerOut)
			derived, err := piped(peerPriv, "wg", "pubkey")
			if err != nil {
				return nil, err
			}
			k.peer[w.Node+":"+w.Interface+":"+p.Name] = strings.TrimSpace(derived)
			k.private[w.Node+":"+p.Name] = peerPriv
		}
	}
	return k, nil
}

// publicKeyFor returns the public key a configured peer presents.
func (k *wireguardKeys) publicKeyFor(w Wireguard, p WGPeer) string {
	if p.PeerRef != "" {
		return k.public[p.PeerRef]
	}
	return k.peer[w.Node+":"+w.Interface+":"+p.Name]
}

func configureWireguard(t *Topology, s *State, keys *wireguardKeys) error {
	for _, w := range t.Wireguard {
		if guestNodes(t)[w.Node] {
			continue
		}
		ns := nsName(t, w.Node)
		dir := filepath.Join(t.RuntimeDir, w.Node)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		key := w.Node + ":" + w.Interface
		keyPath := filepath.Join(dir, w.Interface+".key")
		if err := os.WriteFile(keyPath, []byte(keys.private[key]+"\n"), 0o600); err != nil {
			return err
		}
		s.Wireguard[key] = keys.public[key]
		if err := ipIn(ns, "link", "set", w.Interface, "up"); err != nil {
			return err
		}
		args := []string{"netns", "exec", ns, "wg", "set", w.Interface, "private-key", keyPath,
			"listen-port", fmt.Sprint(w.ListenPort)}
		for _, p := range w.Peers {
			peerPub := keys.publicKeyFor(w, p)
			if peerPub == "" {
				return fmt.Errorf("wireguard %s on %s: peer %s has no key", w.Interface, w.Node, p.Name)
			}
			args = append(args, "peer", peerPub, "allowed-ips", strings.Join(p.AllowedIPs, ","))
			if p.Endpoint != "" {
				args = append(args, "endpoint", p.Endpoint)
			}
			if p.Keepalive > 0 {
				args = append(args, "persistent-keepalive", fmt.Sprint(p.Keepalive))
			}
		}
		if err := mustRun("ip", args...); err != nil {
			return err
		}
	}
	return nil
}

func piped(stdin, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	var out, errOut strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = &errOut
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(errOut.String()))
	}
	return out.String(), nil
}

func applyRoutes(t *Topology) error {
	for _, r := range t.Routes {
		if guestNodes(t)[r.Node] {
			continue
		}
		args := []string{"route", "replace"}
		detail := r.Args
		// `ip route replace TYPE PREFIX` keeps the type before the prefix,
		// while the topology lists it after for readability.
		if n := len(detail); n >= 2 && isRouteType(detail[n-1]) {
			detail = append([]string{detail[n-1]}, detail[:n-1]...)
		}
		if r.Table != "" && r.Table != "main" {
			args = append(args, "table", r.Table)
		}
		args = append(args, detail...)
		if err := ipIn(nsName(t, r.Node), args...); err != nil {
			return fmt.Errorf("route %s table %s: %w", r.Node, r.Table, err)
		}
	}
	for _, r := range t.Rules {
		if guestNodes(t)[r.Node] {
			continue
		}
		args := append([]string{"rule", "add"}, r.Args...)
		if _, err := ipInOut(nsName(t, r.Node), args...); err != nil {
			return fmt.Errorf("rule %s: %w", r.Node, err)
		}
	}
	return nil
}

func isRouteType(t string) bool {
	switch t {
	case "blackhole", "unreachable", "prohibit", "throw":
		return true
	}
	return false
}

func applyFirewall(t *Topology) error {
	for _, f := range t.Firewall {
		if guestNodes(t)[f.Node] {
			continue
		}
		var b strings.Builder
		fmt.Fprintf(&b, "add table inet %s\n", f.Table)
		for _, set := range f.Sets {
			fmt.Fprintf(&b, "add set inet %s %s { type ipv4_addr; flags interval; ", f.Table, set.Name)
			if len(set.Elements) > 0 {
				fmt.Fprintf(&b, "elements = { %s }", strings.Join(set.Elements, ", "))
			}
			b.WriteString("}\n")
		}
		for _, c := range f.Chains {
			fmt.Fprintf(&b, "add chain inet %s %s { type %s hook %s priority %d; policy accept; }\n",
				f.Table, c.Name, c.Type, c.Hook, c.Priority)
			for _, rule := range c.Rules {
				fmt.Fprintf(&b, "add rule inet %s %s %s\n", f.Table, c.Name, rule)
			}
		}
		if err := nftIn(nsName(t, f.Node), b.String()); err != nil {
			return err
		}
	}
	return nil
}

func applyNetem(t *Topology) error {
	for _, n := range t.Netem {
		if guestNodes(t)[n.Node] {
			continue
		}
		ns := nsName(t, n.Node)
		out, err := command("ip", "netns", "exec", ns, "tc", "qdisc", "replace", "dev", n.Iface,
			"root", "netem", "delay", fmt.Sprintf("%dms", n.DelayMs))
		if err != nil {
			return fmt.Errorf("netem %s:%s: %w: %s", n.Node, n.Iface, err, strings.TrimSpace(out))
		}
	}
	return nil
}

// down removes everything the replica created.
func down(t *Topology) error {
	s, err := loadState(t.RuntimeDir)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if s != nil {
		for _, svc := range s.Services {
			stopPID(svc.PID)
		}
		for _, guest := range s.Guests {
			stopGuest(Guest{Name: guest.Name})
		}
	}
	// A guest container can outlive a crashed labctl; remove by name anyway.
	for _, g := range t.Guests {
		stopGuest(g)
	}
	names := t.AllNames()
	if s != nil && len(s.Namespaces) > 0 {
		names = s.Namespaces
	}
	for _, name := range names {
		ns := nsName(t, name)
		if _, err := os.Stat(filepath.Join("/run/netns", ns)); err != nil {
			continue
		}
		if out, err := command("ip", "netns", "pkill", "-9", ns); err == nil {
			_ = out
		}
		mustRun("ip", "netns", "del", ns)
	}
	// Any leftover service process is stopped by namespace deletion; the state
	// file and generated keys stay so reset is auditable.
	os.Remove(statePath(t.RuntimeDir))
	return nil
}

// report is the machine-readable verification result written beside the state.
type report struct {
	Generated      string            `json:"generated"`
	Nodes          []Check           `json:"nodes"`
	Exits          []Check           `json:"exits"`
	DNS            []Check           `json:"dns"`
	Netem          []Check           `json:"netem"`
	Toggle         []Check           `json:"toggle"`
	AllPassed      bool              `json:"allPassed"`
	Extra          map[string]string `json:"extra"`
	TopologyDigest string            `json:"topologyDigest"`
}

type Check struct {
	Name    string `json:"name"`
	Detail  string `json:"detail"`
	Passed  bool   `json:"passed"`
	Command string `json:"command,omitempty"`
}

func writeReport(t *Topology, r *report) error {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(t.RuntimeDir, "verify.json"), append(data, '\n'), 0o600)
}

func tcpPing(addr string) bool {
	conn, err := net.DialTimeout("tcp", addr, 700*time.Millisecond)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}
