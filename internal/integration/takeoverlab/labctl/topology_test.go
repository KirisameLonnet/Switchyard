//go:build linux

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestShippedTopologyLoads(t *testing.T) {
	tp, err := LoadFile(filepath.Join("..", "topology.json"))
	if err != nil {
		t.Fatalf("shipped topology must validate: %v", err)
	}
	if len(tp.Exits) != 6 {
		t.Fatalf("expected six TUN exits, got %d", len(tp.Exits))
	}
	profiles := map[string]bool{}
	for _, e := range tp.Exits {
		if e.Target == "" || e.Identity == "" {
			t.Fatalf("exit %s needs a probe target and identity", e.Name)
		}
		profiles[e.Profile] = true
	}
	for _, want := range []string{"warp", "us", "jp", "lax", "claude", "de"} {
		if !profiles[want] {
			t.Fatalf("missing exit profile %s", want)
		}
	}
	var marks []string
	for _, r := range tp.Rules {
		if r.Node == "dorm" {
			marks = append(marks, strings.Join(r.Args, " "))
		}
	}
	for _, want := range []string{"0xca13", "0x51280", "0x1a117"} {
		found := false
		for _, m := range marks {
			if strings.Contains(m, want) {
				found = true
			}
		}
		if !found {
			t.Fatalf("dorm rules missing fwmark %s", want)
		}
	}
	var dns []string
	for _, s := range tp.Services {
		dns = append(dns, s.Node+":"+s.Name)
	}
	for _, want := range []string{"dorm:dnsmasq", "dorm:dns-gate", "dorm:mosdns"} {
		found := false
		for _, d := range dns {
			if d == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("DNS chain missing %s", want)
		}
	}
}

func TestTopologyRejectsDefects(t *testing.T) {
	base, err := LoadFile(filepath.Join("..", "topology.json"))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		mutate func(*Topology)
		want   string
	}{
		{"duplicate node", func(tp *Topology) { tp.Nodes = append(tp.Nodes, tp.Nodes[0]) }, "duplicate name"},
		{"unknown peer", func(tp *Topology) {
			tp.Nodes[1].Ifaces[0].Peer = "nowhere:Ethernet0"
		}, "unknown peer node"},
		{"missing peer interface", func(tp *Topology) {
			tp.Nodes[1].Ifaces[0].Peer = "exit2:nosuchif"
		}, "has no interface"},
		{"bad address", func(tp *Topology) { tp.Nodes[0].Ifaces[0].Addr[0] = "10.0.0.0/33" }, "bad address"},
		{"exit without backend interface", func(tp *Topology) { tp.Exits[0].Backend = "exit1" }, "has no interface"},
		{"self peerRef", func(tp *Topology) { tp.Wireguard[0].Peers[0].PeerRef = "dorm:wg0" }, "points at itself"},
		{"unknown service kind", func(tp *Topology) { tp.Services[0].Kind = "mystery" }, "unknown kind"},
		{"netem on missing interface", func(tp *Topology) { tp.Netem[0].Iface = "nosuchif" }, "unknown"},
		{"relative runtime dir", func(tp *Topology) { tp.RuntimeDir = "relative/path" }, "absolute path"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			copied := *base
			copied.Nodes = append([]Node(nil), base.Nodes...)
			for i := range copied.Nodes {
				copied.Nodes[i].Ifaces = append([]Iface(nil), base.Nodes[i].Ifaces...)
				copied.Nodes[i].Ifaces[0].Addr = append([]string(nil), base.Nodes[i].Ifaces[0].Addr...)
			}
			copied.Exits = append([]Exit(nil), base.Exits...)
			copied.Services = append([]Service(nil), base.Services...)
			copied.Netem = append([]Netem(nil), base.Netem...)
			copied.Wireguard = append([]Wireguard(nil), base.Wireguard...)
			for i := range copied.Wireguard {
				copied.Wireguard[i].Peers = append([]WGPeer(nil), base.Wireguard[i].Peers...)
			}
			tc.mutate(&copied)
			err := copied.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestRouteTypeOrdering(t *testing.T) {
	if !isRouteType("blackhole") || isRouteType("via") {
		t.Fatal("route type recognition is wrong")
	}
}

func TestBirdConfigKeepsSessionParameters(t *testing.T) {
	conf := birdConfig(Bird{RouterID: "10.20.0.1", LocalAddress: "198.18.10.2",
		LocalAS: 4200010002, Neighbor: "198.18.10.1", NeighborAS: 4200010001,
		StaticRoutes: []string{"198.19.60.0/24 blackhole"}})
	for _, want := range []string{"router id 10.20.0.1;", "local as 4200010002;",
		"neighbor 198.18.10.1 as 4200010001;", "source address 198.18.10.2;",
		"route 198.19.60.0/24 blackhole;"} {
		if !strings.Contains(conf, want) {
			t.Fatalf("bird config missing %q:\n%s", want, conf)
		}
	}
}

func TestParseFlagsAcceptsZoneSpec(t *testing.T) {
	got := parseFlags([]string{"--listen", "127.0.0.1:5355", "--identity", "mosdns", "/tmp/zone.json"})
	if got["listen"] != "127.0.0.1:5355" || got["identity"] != "mosdns" || got["_spec"] != "/tmp/zone.json" {
		t.Fatalf("unexpected flags %#v", got)
	}
}

func TestStateRoundTrip(t *testing.T) {
	dir := t.TempDir()
	s := &State{RuntimeDir: dir, Prefix: "swy", Namespaces: []string{"a", "b"},
		Services: []ServiceRef{{Name: "x", Node: "a", PID: 42}}, Wireguard: map[string]string{"a:wg0": "pub"}}
	if err := saveState(s); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "state.json")); err != nil {
		t.Fatal(err)
	}
	got, err := loadState(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Namespaces) != 2 || got.Services[0].PID != 42 || got.Wireguard["a:wg0"] != "pub" {
		t.Fatalf("state did not round trip: %#v", got)
	}
}
