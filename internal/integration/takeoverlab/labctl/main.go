//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strings"
	"time"
)

const usage = `usage: labctl <command> [arguments]

  up TOPOLOGY.json            build the replica (needs root)
  reset TOPOLOGY.json         remove every namespace and service
  status TOPOLOGY.json        print the recorded state
  toggle TOPOLOGY.json EXIT up|down
                              simulate an exit backend outage while the
                              interface stays UP
  verify TOPOLOGY.json        run the reachability, TUN, DNS and netem checks
  shadow TOPOLOGY.json [--plan CLASSES.json] [--report OUT.json] [--table OUT.txt]
                              run a shadow comparison; the classes file names the
                              candidate egress per device and destination
  guest-exec TOPOLOGY.json NODE
                              run the script on stdin in a guest node console
  serve ...                   internal: in-namespace helpers
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "serve":
		if err := serve(os.Args[2], os.Args[3:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	case "up", "reset", "status", "toggle", "verify":
	case "guest-exec":
		if len(os.Args) != 4 {
			fmt.Fprint(os.Stderr, usage)
			os.Exit(2)
		}
		t, err := LoadFile(os.Args[2])
		if err == nil {
			err = guestExec(t, os.Args[3], os.Stdin, os.Stdout)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	case "shadow":
		if len(os.Args) < 4 {
			fmt.Fprint(os.Stderr, usage)
			os.Exit(2)
		}
		t, err := LoadFile(os.Args[2])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if len(os.Args) < 4 {
			fmt.Fprint(os.Stderr, usage)
			os.Exit(2)
		}
		plan, err := LoadShadowPlan(os.Args[3])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		var jsonOut, tableOut string
		for i := 4; i+1 < len(os.Args); i += 2 {
			switch os.Args[i] {
			case "--report":
				jsonOut = os.Args[i+1]
			case "--table":
				tableOut = os.Args[i+1]
			default:
				fmt.Fprint(os.Stderr, usage)
				os.Exit(2)
			}
		}
		if err := shadow(t, plan.Classes, jsonOut, tableOut); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if len(os.Args) < 3 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	t, err := LoadFile(os.Args[2])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	switch os.Args[1] {
	case "up":
		err = withTrace("up", func() error { return up(t) })
		if err == nil {
			fmt.Printf("replica up: %d namespaces in %s\n", len(t.AllNames()), t.RuntimeDir)
		}
	case "reset":
		err = down(t)
		if err == nil {
			fmt.Printf("replica reset: %d namespaces removed\n", len(t.AllNames()))
		}
	case "status":
		err = status(t)
	case "toggle":
		if len(os.Args) != 5 {
			fmt.Fprint(os.Stderr, usage)
			os.Exit(2)
		}
		err = toggle(t, os.Args[3], os.Args[4])
	case "verify":
		err = verify(t)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// withTrace turns a panic into a normal error so a failing run always prints a
// reason instead of dying silently behind sudo or a timeout wrapper.
func withTrace(name string, fn func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%s panicked: %v\n%s", name, r, debug.Stack())
		}
	}()
	return fn()
}

func status(t *Topology) error {
	s, err := loadState(t.RuntimeDir)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(data))
	live := 0
	for _, svc := range s.Services {
		if alive(svc.PID) {
			live++
		}
	}
	fmt.Printf("%d/%d services alive\n", live, len(s.Services))
	return nil
}

func toggle(t *Topology, exitName, action string) error {
	var target *Exit
	for i := range t.Exits {
		if t.Exits[i].Name == exitName {
			target = &t.Exits[i]
		}
	}
	if target == nil {
		return fmt.Errorf("unknown exit %q", exitName)
	}
	var event string
	switch action {
	case "down":
		event = fmt.Sprintf("EXIT_DOWN %s backend=%s interface stays UP", exitName, target.Backend)
	case "up":
		event = fmt.Sprintf("EXIT_UP %s backend=%s", exitName, target.Backend)
	default:
		return fmt.Errorf("toggle action must be up or down")
	}
	if err := setExitDown(t, *target, action == "down"); err != nil {
		return err
	}
	recordEvent(t, event)
	fmt.Println(event)
	return nil
}

func recordEvent(t *Topology, event string) {
	path := t.RuntimeDir + "/events.log"
	line := time.Now().UTC().Format(time.RFC3339) + " " + event + "\n"
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.WriteString(line)
}

func verify(t *Topology) error {
	warmWireguard(t)
	r := &report{Generated: time.Now().UTC().Format(time.RFC3339), Extra: map[string]string{}}
	for _, n := range t.Nodes {
		check := Check{Name: n.Name, Command: "ip -br addr show (in " + nsName(t, n.Name) + ")"}
		if _, err := os.Stat("/run/netns/" + nsName(t, n.Name)); err == nil {
			out, addrErr := ipInOut(nsName(t, n.Name), "-br", "addr", "show")
			check.Passed = addrErr == nil && strings.Count(out, "UP") >= 1
			check.Detail = "namespace present"
			r.Extra["addr:"+n.Name] = strings.TrimSpace(out)
		} else if g := guestFor(t, n.Name); g != nil {
			check.Command = "guest " + g.Name + " (" + g.Product + " " + g.Version + ")"
			check.Passed = guestStateFor(t, g.Name) != nil
			check.Detail = "node is provided by a QEMU guest; its addresses are proven by the guest checks"
		} else {
			check.Detail = err.Error()
		}
		r.Nodes = append(r.Nodes, check)
	}
	for _, p := range t.Pings {
		check := Check{Name: p.From + "->" + p.To,
			Command: fmt.Sprintf("ip netns exec %s ping -c2 -W2 %s", nsName(t, p.From), p.To),
			Detail:  p.Note}
		var ok bool
		var out string
		if g := guestFor(t, p.From); g != nil {
			check.Command = fmt.Sprintf("guest %s: ping -c2 %s", g.Name, p.To)
			ok, out = guestPing(t, *g, p.To, 2)
		} else {
			ok, out = pingOK(nsName(t, p.From), p.To, 2)
		}
		check.Passed = ok
		if !ok {
			check.Detail += ": " + lastLine(out)
		}
		r.Nodes = append(r.Nodes, check)
	}
	for _, e := range t.Exits {
		down, _ := exitDown(t, e)
		check := Check{Name: e.Name, Detail: e.Profile + " via " + e.Backend}
		check.Command = fmt.Sprintf("ip netns exec %s nc -w2 %s", nsName(t, e.Node), e.Target)
		identity, err := dialFrom(t, e.Node, e.Target)
		if down {
			check.Passed = err != nil
			check.Detail = fmt.Sprintf("backend toggled down, flow %v", err)
		} else if err == nil {
			check.Passed = identity == e.Identity
			check.Detail = fmt.Sprintf("%s answered %q, want %q", e.Target, identity, e.Identity)
		} else {
			check.Detail = err.Error()
		}
		r.Exits = append(r.Exits, check)
	}
	for _, p := range t.DNSProbes {
		check := Check{Name: p.Node + "@" + p.Server + " " + p.Name, Detail: p.Note,
			Command: fmt.Sprintf("ip netns exec %s dig @%s %s A", nsName(t, p.Node), p.Server, p.Name)}
		answer, status, err := digIn(nsName(t, p.Node), p.Server, p.Name)
		if err != nil {
			check.Detail = err.Error()
		} else {
			check.Passed = status == p.Status && (p.Want == "" || answer == p.Want)
			check.Detail = fmt.Sprintf("status %s answer %q, want status %s answer %q",
				status, answer, p.Status, p.Want)
		}
		r.DNS = append(r.DNS, check)
	}
	for _, ne := range t.Netem {
		check := Check{Name: ne.Node + ":" + ne.Iface,
			Command: fmt.Sprintf("ip netns exec %s tc qdisc show dev %s", nsName(t, ne.Node), ne.Iface)}
		out, err := command("ip", "netns", "exec", nsName(t, ne.Node), "tc", "qdisc", "show", "dev", ne.Iface)
		check.Passed = err == nil && strings.Contains(out, fmt.Sprintf("%dms", ne.DelayMs))
		check.Detail = strings.TrimSpace(out)
		r.Netem = append(r.Netem, check)
	}
	for _, edge := range []struct{ from, to string }{
		{"ctl-dorm", "10.90.0.2"}, {"ctl-company", "10.90.0.1"},
	} {
		check := Check{Name: "latency " + edge.from + "->" + edge.to,
			Command: fmt.Sprintf("ip netns exec %s ping -c3 -W2 %s", nsName(t, edge.from), edge.to)}
		ok, out := pingOK(nsName(t, edge.from), edge.to, 3)
		check.Passed = ok
		check.Detail = strings.TrimSpace(lastLine(out))
		r.Netem = append(r.Netem, check)
	}
	r.Toggle = append(r.Toggle, guestChecks(t)...)
	r.Toggle = append(r.Toggle, toggleCycle(t)...)
	r.Toggle = append(r.Toggle, birdAndPeerChecks(t)...)
	r.AllPassed = true
	for _, group := range [][]Check{r.Nodes, r.Exits, r.DNS, r.Netem, r.Toggle} {
		for _, c := range group {
			if !c.Passed {
				r.AllPassed = false
			}
		}
	}
	if err := writeReport(t, r); err != nil {
		return err
	}
	data, _ := json.MarshalIndent(r, "", "  ")
	fmt.Println(string(data))
	if !r.AllPassed {
		return fmt.Errorf("verification failed; report at %s/verify.json", t.RuntimeDir)
	}
	return nil
}

// toggleCycle proves every TUN can be cut and restored without disturbing the
// interface or the remaining exits, matching the live "backend down, link up"
// condition.
func toggleCycle(t *Topology) []Check {
	var checks []Check
	for _, e := range t.Exits {
		if e.Target == "" {
			continue
		}
		// An exit that starts down is brought up for its own cycle and cut again
		// afterwards, so the cycle leaves the replica in its declared state.
		if e.InitiallyDown {
			_ = setExitDown(t, e, false)
		}
		if err := setExitDown(t, e, true); err != nil {
			checks = append(checks, Check{Name: "toggle " + e.Name, Detail: err.Error()})
			continue
		}
		_, flowErr := dialFrom(t, e.Node, e.Target)
		linkOut, linkErr := nodeLink(t, e.Node, e.Interface)
		otherOK := true
		for _, other := range t.Exits {
			if other.Name == e.Name || other.Target == "" || other.InitiallyDown {
				continue
			}
			if identity, err := dialFrom(t, e.Node, other.Target); err != nil || identity != other.Identity {
				otherOK = false
			}
		}
		if err := setExitDown(t, e, false); err != nil {
			checks = append(checks, Check{Name: "toggle " + e.Name, Detail: err.Error()})
			continue
		}
		restored, restoreErr := dialFrom(t, e.Node, e.Target)
		if e.InitiallyDown {
			_ = setExitDown(t, e, true)
		}
		checks = append(checks, Check{Name: "toggle " + e.Name,
			Passed: flowErr != nil && linkErr == nil && strings.Contains(linkOut, "UP") &&
				otherOK && restoreErr == nil && restored == e.Identity,
			Detail: fmt.Sprintf("down: flow err=%v, link %q; others intact=%t; restored=%q",
				flowErr, strings.TrimSpace(linkOut), otherOK, restored)})
	}
	return checks
}

// birdAndPeerChecks confirms the eBGP session is Established and the number of
// WireGuard peers matches the topology, so later failure rehearsal starts from
// a known state.
// guestChecks proves the firmware-level facts inside each virtual machine: the
// exact release, the native firewall table or PF state, and the tunnel/TUN
// state the field device would show.
func guestChecks(t *Topology) []Check {
	var checks []Check
	for _, g := range t.Guests {
		st := guestStateFor(t, g.Name)
		if st == nil {
			checks = append(checks, Check{Name: "guest " + g.Name, Detail: "not running"})
			continue
		}
		for _, want := range guestCheckCommands(t, g) {
			out, err := guestShell(t, g, want.Command, 60*time.Second)
			ok := err == nil && strings.Contains(out, want.Want)
			checks = append(checks, Check{Name: "guest " + g.Name + " " + want.Name,
				Command: want.Command, Detail: want.Note + ": " + serialTail(out), Passed: ok})
		}
	}
	return checks
}

func guestStateFor(t *Topology, name string) *GuestState {
	s, err := loadState(t.RuntimeDir)
	if err != nil {
		return nil
	}
	for i := range s.Guests {
		if s.Guests[i].Name == name {
			return &s.Guests[i]
		}
	}
	return nil
}

func birdAndPeerChecks(t *Topology) []Check {
	var checks []Check
	for _, b := range t.Birds {
		if g := guestFor(t, b.Node); g != nil {
			out, err := guestShell(t, *g, "pgrep -x bird >/dev/null && echo 1 || echo 0", 60*time.Second)
			checks = append(checks, Check{Name: "bgp " + b.Node,
				Command: "guest " + g.Name + ": pgrep -x bird (session state is proven by the peer side)",
				Passed:  err == nil && regexp.MustCompile(`(?m)^[1-9][0-9]*\s*$`).MatchString(out),
				Detail:  serialTail(out)})
			continue
		}
		out, err := command("ip", "netns", "exec", nsName(t, b.Node), "birdc", "-s",
			filepath.Join(t.RuntimeDir, b.Node, "bird.ctl"), "show", "protocols", "all")
		checks = append(checks, Check{Name: "bgp " + b.Node,
			Command: "birdc show protocols all",
			Passed:  err == nil && strings.Contains(out, "Established"),
			Detail:  strings.TrimSpace(firstMatchingLine(out, "BGP"))})
	}
	for _, w := range t.Wireguard {
		if g := guestFor(t, w.Node); g != nil {
			cmd := "wg show " + w.Interface + " peers | wc -l"
			if g.Product == "opnsense" {
				cmd = "wg show " + w.Interface + " peers | wc -l | tr -d ' '"
			}
			out, err := guestShell(t, *g, cmd, 60*time.Second)
			want := fmt.Sprint(len(w.Peers))
			checks = append(checks, Check{Name: "peers " + w.Node + ":" + w.Interface,
				Command: "guest " + g.Name + ": " + cmd,
				Passed:  err == nil && regexp.MustCompile(`(?m)^\s*`+want+`\s*$`).MatchString(out),
				Detail:  fmt.Sprintf("want %s peers; %s", want, serialTail(out))})
			continue
		}
		out, err := command("ip", "netns", "exec", nsName(t, w.Node), "wg", "show", w.Interface, "peers")
		if err != nil {
			checks = append(checks, Check{Name: "peers " + w.Node + ":" + w.Interface, Detail: err.Error()})
			continue
		}
		count := len(strings.Fields(out))
		checks = append(checks, Check{Name: "peers " + w.Node + ":" + w.Interface,
			Command: "wg show " + w.Interface + " peers",
			Passed:  count == len(w.Peers),
			Detail:  fmt.Sprintf("%d peers configured, %d expected", count, len(w.Peers))})
	}
	return checks
}

func firstMatchingLine(out, needle string) string {
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, needle) && strings.Contains(line, "Established") {
			return line
		}
	}
	return ""
}

// warmWireguard drives an initial handshake on every declared tunnel so a
// first-packet handshake delay is not mistaken for an outage.
func warmWireguard(t *Topology) {
	for _, w := range t.Wireguard {
		for _, p := range w.Peers {
			if p.Endpoint == "" || p.PeerRef == "" {
				continue
			}
			peerNode, peerIface, _ := strings.Cut(p.PeerRef, ":")
			for _, other := range t.Wireguard {
				if other.Node != peerNode || other.Interface != peerIface || len(other.Addresses) == 0 {
					continue
				}
				addr, _, _ := strings.Cut(other.Addresses[0], "/")
				for range 20 {
					if out, err := command("ip", "netns", "exec", nsName(t, w.Node),
						"ping", "-c", "1", "-W", "1", addr); err == nil && strings.Contains(out, "1 received") {
						break
					}
					time.Sleep(150 * time.Millisecond)
				}
			}
		}
	}
}

// pingOK retries a ping so a transient first-packet handshake does not fail
// the check.
func pingOK(ns, target string, want int) (bool, string) {
	var out string
	for range 5 {
		o, err := command("ip", "netns", "exec", ns, "ping", "-c", fmt.Sprint(want), "-W", "2", target)
		out = o
		if err == nil && strings.Contains(o, fmt.Sprintf("%d received", want)) {
			return true, o
		}
		time.Sleep(200 * time.Millisecond)
	}
	return false, out
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return lines[len(lines)-1]
}

// nodeLink reports one interface's link line from a node's namespace or guest.
func nodeLink(t *Topology, node, iface string) (string, error) {
	if g := guestFor(t, node); g != nil {
		out, err := guestShell(t, *g, "ip -br link show "+iface+" | grep -E '^"+iface+"[ @]'", 30*time.Second)
		if err != nil {
			return out, err
		}
		for _, line := range strings.Split(out, "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), iface) {
				return line, nil
			}
		}
		return out, fmt.Errorf("no link line for %s", iface)
	}
	return command("ip", "netns", "exec", nsName(t, node), "ip", "-br", "link", "show", iface)
}
