//go:build linux

package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// startServices launches every long-running daemon inside its namespace.
func startServices(t *Topology, s *State) error {
	bin, err := os.Executable()
	if err != nil {
		return err
	}
	guests := guestNodes(t)
	for _, svc := range t.Services {
		// Services on a guest node are started by that firmware's own init.
		if guests[svc.Node] {
			continue
		}
		if err := os.MkdirAll(filepath.Join(t.RuntimeDir, svc.Node), 0o700); err != nil {
			return err
		}
		logPath := filepath.Join(t.RuntimeDir, svc.Node, svc.Name+".log")
		if svc.Kind == "zone" {
			records, err := json.MarshalIndent(svc.Records, "", "  ")
			if err != nil {
				return err
			}
			if err := os.WriteFile(specPath(t, svc.Node), append(records, '\n'), 0o600); err != nil {
				return err
			}
		}
		var pid int
		switch svc.Kind {
		case "dnsmasq":
			args := []string{"dnsmasq", "--no-daemon", "--no-resolv", "--no-hosts", "--bind-interfaces",
				"--user=root", "--pid-file=/tmp/" + svc.Name + ".pid", "--log-facility=-"}
			args = append(args, svc.Args...)
			pid, err = spawn(nsName(t, svc.Node), logPath, args...)
		case "echo":
			pid, err = spawn(nsName(t, svc.Node), logPath, bin, "serve", "echo",
				"--listen", svc.Listen, "--identity", svc.Identity)
		case "zone":
			pid, err = spawn(nsName(t, svc.Node), logPath, bin, "serve", "zone",
				"--listen", svc.Listen, "--identity", svc.Identity, specPath(t, svc.Node))
		case "forward":
			pid, err = spawn(nsName(t, svc.Node), logPath, bin, "serve", "forward",
				"--listen", svc.Listen, "--upstream", svc.Upstream, "--identity", svc.Identity)
		case "gate":
			pid, err = spawn(nsName(t, svc.Node), logPath, bin, "serve", "gate",
				"--listen", svc.Listen, "--upstream", svc.Upstream, "--identity", svc.Identity,
				"--deny", strings.Join(svc.Deny, ","))
		}
		if err != nil {
			return fmt.Errorf("service %s on %s: %w", svc.Name, svc.Node, err)
		}
		s.Services = append(s.Services, ServiceRef{Name: svc.Name, Node: svc.Node, PID: pid})
	}
	return nil
}

func specPath(t *Topology, node string) string {
	return filepath.Join(t.RuntimeDir, node, "zone.json")
}

// startBird runs BIRD inside the namespace with a generated configuration so
// the eBGP session between the dorm router and the upstream is real.
func startBird(t *Topology, s *State) error {
	guests := guestNodes(t)
	for _, b := range t.Birds {
		// A guest runs BIRD itself, configured by its first-boot step.
		if guests[b.Node] {
			continue
		}
		ns := nsName(t, b.Node)
		dir := filepath.Join(t.RuntimeDir, b.Node)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		conf := birdConfig(b)
		confPath := filepath.Join(dir, "bird.conf")
		if err := os.WriteFile(confPath, []byte(conf), 0o600); err != nil {
			return err
		}
		// BIRD drops privileges; run as root with an explicit control socket so
		// birdc can be reached without touching any host path.
		sock := filepath.Join(dir, "bird.ctl")
		pid, err := spawn(ns, filepath.Join(dir, "bird.log"), "bird", "-f", "-c", confPath, "-s", sock)
		if err != nil {
			return fmt.Errorf("bird on %s: %w", b.Node, err)
		}
		s.Services = append(s.Services, ServiceRef{Name: "bird", Node: b.Node, PID: pid})
	}
	return nil
}

func birdConfig(b Bird) string {
	var out strings.Builder
	fmt.Fprintf(&out, "router id %s;\n", b.RouterID)
	out.WriteString("log stderr all;\n")
	fmt.Fprintf(&out, "protocol device {}\n")
	fmt.Fprintf(&out, "protocol direct { ipv4; }\n")
	fmt.Fprintf(&out, "protocol kernel { ipv4 { export all; import none; }; persist no; }\n")
	fmt.Fprintf(&out, "protocol static local_static { ipv4;\n")
	for _, r := range b.StaticRoutes {
		fmt.Fprintf(&out, "  route %s;\n", r)
	}
	out.WriteString("}\n")
	fmt.Fprintf(&out, "protocol bgp upstream {\n  description \"%d to %d\";\n", b.LocalAS, b.NeighborAS)
	fmt.Fprintf(&out, "  local as %d;\n", b.LocalAS)
	fmt.Fprintf(&out, "  neighbor %s as %d;\n", b.Neighbor, b.NeighborAS)
	if b.LocalAddress != "" {
		fmt.Fprintf(&out, "  source address %s;\n", b.LocalAddress)
	}
	out.WriteString("  ipv4 {\n    import all;\n    export all;\n  };\n}\n")
	return out.String()
}

// serve implements the in-namespace helpers the topology declares.
func serve(kind string, args []string) error {
	opts := parseFlags(args)
	switch kind {
	case "echo":
		return serveEcho(opts["listen"], opts["identity"])
	case "zone":
		return serveZone(opts["listen"], opts["identity"], opts["_spec"])
	case "forward":
		return serveDNS(opts["listen"], opts["upstream"], opts["identity"], nil)
	case "gate":
		return serveDNS(opts["listen"], opts["upstream"], opts["identity"], splitList(opts["deny"]))
	case "dial":
		return dialOnce(opts["target"])
	}
	return fmt.Errorf("unknown serve kind %q", kind)
}

func parseFlags(args []string) map[string]string {
	out := map[string]string{}
	var positional []string
	for i := 0; i < len(args); i++ {
		if strings.HasPrefix(args[i], "--") {
			key := strings.TrimPrefix(args[i], "--")
			if i+1 < len(args) {
				out[key] = args[i+1]
				i++
			}
			continue
		}
		positional = append(positional, args[i])
	}
	if len(positional) > 0 {
		out["_spec"] = positional[len(positional)-1]
	}
	return out
}

func splitList(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}

// serveEcho answers a TCP greeting with its identity so a caller can prove
// which exit backend actually carried the traffic.
func serveEcho(listen, identity string) error {
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		go func(c net.Conn) {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			_, _ = io.WriteString(c, identity+"\n")
		}(conn)
	}
}

type zoneRecord struct {
	Name    string `json:"name"`
	Address string `json:"address"`
}

// serveZone answers A queries from a fixed record table.
func serveZone(listen, identity, spec string) error {
	var records []zoneRecord
	if spec != "" {
		if err := readJSON(spec, &records); err != nil {
			return err
		}
	}
	addr, err := net.ResolveUDPAddr("udp", listen)
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return err
	}
	table := map[string]string{}
	for _, r := range records {
		table[strings.TrimSuffix(strings.ToLower(r.Name), ".")] = r.Address
	}
	buf := make([]byte, 4096)
	for {
		n, client, err := conn.ReadFromUDP(buf)
		if err != nil {
			return err
		}
		var req dnsmessage.Message
		if req.Unpack(buf[:n]) != nil || len(req.Questions) != 1 {
			continue
		}
		q := req.Questions[0]
		name := strings.TrimSuffix(strings.ToLower(q.Name.String()), ".")
		reply := dnsmessage.Message{Header: dnsmessage.Header{ID: req.ID, Response: true,
			RecursionAvailable: true, Authoritative: true}}
		reply.Questions = req.Questions
		if ip, ok := table[name]; ok && q.Type == dnsmessage.TypeA {
			parsed := net.ParseIP(ip).To4()
			if parsed != nil {
				reply.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{
					Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 30},
					Body: &dnsmessage.AResource{A: [4]byte(parsed)}}}
			}
		}
		body, err := reply.Pack()
		if err != nil {
			continue
		}
		_, _ = conn.WriteToUDP(body, client)
	}
}

// serveDNS is a forwarding resolver: the generic gate (deny list) and the
// mosdns placeholder share it. A denied suffix is answered with NXDOMAIN so
// the gate is observable.
func serveDNS(listen, upstream, identity string, deny []string) error {
	addr, err := net.ResolveUDPAddr("udp", listen)
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return err
	}
	buf := make([]byte, 4096)
	for {
		n, client, err := conn.ReadFromUDP(buf)
		if err != nil {
			return err
		}
		packet := make([]byte, n)
		copy(packet, buf[:n])
		go func(packet []byte, client *net.UDPAddr) {
			var req dnsmessage.Message
			if req.Unpack(packet) != nil || len(req.Questions) != 1 {
				return
			}
			q := req.Questions[0]
			name := strings.TrimSuffix(strings.ToLower(q.Name.String()), ".")
			for _, suffix := range deny {
				if name == suffix || strings.HasSuffix(name, "."+suffix) {
					reply := dnsmessage.Message{Header: dnsmessage.Header{ID: req.ID, Response: true,
						RecursionAvailable: true, RCode: dnsmessage.RCodeNameError}}
					reply.Questions = req.Questions
					if body, err := reply.Pack(); err == nil {
						_, _ = conn.WriteToUDP(body, client)
					}
					return
				}
			}
			var answer []byte
			var err error
			if upstream != "" {
				answer, err = exchangeUDP(upstream, packet)
			}
			if err != nil || len(answer) == 0 {
				reply := dnsmessage.Message{Header: dnsmessage.Header{ID: req.ID, Response: true,
					RecursionAvailable: true, RCode: dnsmessage.RCodeServerFailure}}
				reply.Questions = req.Questions
				if body, err := reply.Pack(); err == nil {
					_, _ = conn.WriteToUDP(body, client)
				}
				return
			}
			_, _ = conn.WriteToUDP(answer, client)
		}(packet, client)
	}
}

func exchangeUDP(address string, packet []byte) ([]byte, error) {
	conn, err := net.DialTimeout("udp", address, 2*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(packet); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// queryA performs one A lookup so the verification step can inspect the answer
// chain and its TTL-independent contents.
func queryA(address, name string) (net.IP, error) {
	conn, err := net.DialTimeout("udp", address, 2*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	req := dnsmessage.Message{Header: dnsmessage.Header{ID: 0x1422, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name + "."),
			Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	raw, err := req.Pack()
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write(raw); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	var reply dnsmessage.Message
	if err := reply.Unpack(buf[:n]); err != nil {
		return nil, err
	}
	if reply.RCode != dnsmessage.RCodeSuccess {
		return nil, fmt.Errorf("rcode %v", reply.RCode)
	}
	for _, answer := range reply.Answers {
		if a, ok := answer.Body.(*dnsmessage.AResource); ok {
			return net.IP(a.A[:]), nil
		}
	}
	return nil, fmt.Errorf("no A answer")
}

func readJSON(path string, v any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return jsonDecode(bufio.NewReader(f), v)
}

// setExitDown models "backend unreachable while the interface stays UP": the
// backend node drops every packet arriving over the tunnel, so the link keeps
// carrier and the route stays installed, but no flow completes.
func setExitDown(t *Topology, e Exit, down bool) error {
	ns := nsName(t, e.Backend)
	const table = "lab_toggle"
	if !down {
		_, _ = command("ip", "netns", "exec", ns, "nft", "delete", "table", "inet", table)
		return nil
	}
	script := fmt.Sprintf(`add table inet %[1]s
add chain inet %[1]s input { type filter hook prerouting priority -10; policy accept; }
add rule inet %[1]s input iifname "%[2]s" counter drop
`, table, e.Interface)
	return nftIn(ns, script)
}

func exitDown(t *Topology, e Exit) (bool, error) {
	out, err := command("ip", "netns", "exec", nsName(t, e.Backend), "nft", "list", "table", "inet", "lab_toggle")
	if err != nil {
		return false, nil
	}
	return strings.Contains(out, "drop"), nil
}

// dialOnce is the guest-side client for the echo service: BusyBox nc has no
// connect timeout, so the guest uses this helper to read one identity line.
func dialOnce(target string) error {
	conn, err := net.DialTimeout("tcp", target, 2*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil && line == "" {
		return err
	}
	fmt.Println(strings.TrimSpace(line))
	return nil
}
