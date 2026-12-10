//go:build linux && switchyard_isolated_test

package egressprobe

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"switchyard/internal/domain"
)

const (
	isolatedTarget   = "192.0.2.2"
	isolatedProbe    = "192.0.2.1"
	isolatedProbeIf  = "probe0"
	isolatedTargetIf = "target0"
	isolatedDecoyIf  = "decoy0"
	isolatedSpareIf  = "spare0"
	// The probe mark is reserved for probes; the policy mark stands in for a
	// business policy mark that nft drops and RPDB blackholes.
	isolatedProbeMark  = 0x40000001
	isolatedPolicyMark = 0x40000000
)

func TestIsolatedEgressProbeThroughBoundDevice(t *testing.T) {
	parent := os.Getenv("SWITCHYARD_ISOLATED_PARENT_NET")
	if parent == "" {
		t.Skip("requires a new isolated network namespace")
	}
	current, err := os.Readlink("/proc/self/ns/net")
	interfaces, ifErr := net.Interfaces()
	if err != nil || ifErr != nil || os.Geteuid() != 0 || current == parent || !isolatedLoopbackOnly(interfaces) {
		t.Fatal("refusing non-isolated namespace")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	run := func(program string, args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(t.Context(), program, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v: %v %s", program, args, err, out)
		}
		return string(out)
	}
	// The production probe reads carrier from /sys/class/net. This test runs in
	// a fresh network namespace created by unshare, which does not remount
	// sysfs; mount a namespace-local copy so the carrier reads describe this
	// namespace instead of the host. Harmless if sysfs already matches.
	remountSysfs(t)
	run("ip", "link", "set", "lo", "up")

	// probe0 stays here; target0 moves into the target namespace so a local
	// route cannot shortcut the probe.
	run("ip", "link", "add", isolatedProbeIf, "type", "veth", "peer", "name", isolatedTargetIf)
	target := startIsolatedTarget(t, func(tid int) error {
		// The link is moved from here, in the parent namespace where it was
		// created.
		out, err := exec.CommandContext(t.Context(), "ip", "link", "set", isolatedTargetIf, "netns", fmt.Sprint(tid)).CombinedOutput()
		if err != nil {
			return fmt.Errorf("move %s: %w %s", isolatedTargetIf, err, out)
		}
		return nil
	})
	run("ip", "addr", "add", isolatedProbe+"/24", "dev", isolatedProbeIf)
	run("ip", "link", "set", isolatedProbeIf, "up")

	config := domain.DefaultEgressProbeConfig()
	config.Target = netip.MustParseAddr(isolatedTarget)
	config.Port = target.port
	config.Path = "/ok"
	config.Timeout = 400 * time.Millisecond
	config.Interval = time.Second

	// Carrier up is only a prerequisite; the 204 probe proves reachability.
	result := mustRunProbe(t, isolatedProbeIf, isolatedProbeMark, config)
	if !result.CarrierUp || !result.Reachable || result.Failure != domain.EgressProbeNoFailure || result.Latency <= 0 {
		t.Fatalf("204 target not proven reachable: %+v", result)
	}

	// A non-204 answer is a failed probe even though the exchange completed.
	status := config
	status.Path = "/bad"
	result = mustRunProbe(t, isolatedProbeIf, isolatedProbeMark, status)
	if result.Reachable || result.Failure != domain.EgressProbeUnexpectedStatus {
		t.Fatalf("non-204 answer accepted: %+v", result)
	}

	// A silent target exceeds the probe deadline.
	slow := config
	slow.Path = "/slow"
	result = mustRunProbe(t, isolatedProbeIf, isolatedProbeMark, slow)
	if result.Reachable || result.Failure != domain.EgressProbeTimedOut {
		t.Fatalf("silent target not timed out: %+v", result)
	}

	// A refused connection is unreachable, not a timeout.
	refused := config
	refused.Path = ""
	refused.Method = domain.EgressProbeTCP
	refused.Port = target.port + 1
	result = mustRunProbe(t, isolatedProbeIf, isolatedProbeMark, refused)
	if result.Reachable || result.Failure != domain.EgressProbeUnreachable {
		t.Fatalf("refused connection misclassified: %+v", result)
	}

	// The TCP method proves reachability on its own.
	tcp := config
	tcp.Path = ""
	tcp.Method = domain.EgressProbeTCP
	tcp.Port = target.port
	if result := mustRunProbe(t, isolatedProbeIf, isolatedProbeMark, tcp); !result.Reachable {
		t.Fatalf("TCP probe failed: %+v", result)
	}

	// Business policy must not steer the probe. A policy mark that nft drops
	// and RPDB blackholes must leave the probe mark untouched.
	run("nft", "add", "table", "inet", "swy_probe_test")
	run("nft", "add", "chain", "inet", "swy_probe_test", "out", "{ type filter hook output priority 0; policy accept; }")
	run("nft", "add", "rule", "inet", "swy_probe_test", "out", "meta mark", hexMark(isolatedPolicyMark), "counter", "drop")
	run("nft", "add", "rule", "inet", "swy_probe_test", "out", "meta mark", hexMark(isolatedProbeMark), "counter")
	run("ip", "rule", "add", "fwmark", hexMark(isolatedPolicyMark), "unreachable", "pref", "50")
	defer run("ip", "rule", "del", "fwmark", hexMark(isolatedPolicyMark), "unreachable", "pref", "50")

	if result := mustRunProbe(t, isolatedProbeIf, isolatedProbeMark, config); !result.Reachable {
		t.Fatalf("business policy steered the probe: %+v", result)
	}
	probePackets, policyPackets := isolatedCounters(t, run)
	if probePackets == 0 || policyPackets != 0 {
		t.Fatalf("probe did not carry only its dedicated mark: probe=%d policy=%d", probePackets, policyPackets)
	}

	// Device binding must override the main table: a /32 route to the target
	// through an unconfigured decoy pair swallows an unbound connection, so a
	// successful bound probe proves the binding carried it.
	run("ip", "link", "add", isolatedDecoyIf, "type", "veth", "peer", "name", isolatedSpareIf)
	run("ip", "link", "set", isolatedDecoyIf, "up")
	run("ip", "link", "set", isolatedSpareIf, "up")
	run("ip", "route", "replace", isolatedTarget+"/32", "dev", isolatedDecoyIf)
	defer run("ip", "route", "del", isolatedTarget+"/32", "dev", isolatedDecoyIf)
	unbound := net.Dialer{Timeout: 300 * time.Millisecond}
	if connection, err := unbound.DialContext(t.Context(), "tcp4", net.JoinHostPort(isolatedTarget, fmt.Sprint(target.port))); err == nil {
		connection.Close()
		t.Fatal("the decoy route did not capture an unbound connection; the binding is unproven")
	}
	if result := mustRunProbe(t, isolatedProbeIf, isolatedProbeMark, config); !result.Reachable {
		t.Fatalf("device binding did not override the decoy route: %+v", result)
	}

	// Carrier down is a fault without a probe attempt; carrier up afterwards
	// is still not proof.
	run("ip", "link", "set", isolatedProbeIf, "down")
	result = mustRunProbe(t, isolatedProbeIf, isolatedProbeMark, config)
	if result.CarrierUp || result.Reachable || result.Failure != domain.EgressProbeCarrierDown {
		t.Fatalf("carrier down was not reported as a fault: %+v", result)
	}
	run("ip", "link", "set", isolatedProbeIf, "up")
	if result := mustRunProbe(t, isolatedProbeIf, isolatedProbeMark, config); !result.Reachable {
		t.Fatalf("restored link did not recover: %+v", result)
	}

	// A disappeared device cannot report carrier; that must not read as usable.
	run("ip", "link", "del", isolatedProbeIf)
	result = mustRunProbe(t, isolatedProbeIf, isolatedProbeMark, config)
	if result.CarrierUp || result.Reachable || result.Failure != domain.EgressProbeCarrierUnknown {
		t.Fatalf("missing device was not reported as carrier unknown: %+v", result)
	}
}

// remountSysfs gives the test namespace its own sysfs view. It is best effort:
// a host whose sysfs already describes this namespace is left untouched.
func remountSysfs(t *testing.T) {
	t.Helper()
	if _, err := os.Stat("/sys/class/net/lo"); err != nil {
		t.Fatal(err)
	}
	out, err := exec.CommandContext(t.Context(), "mount", "-t", "sysfs", "sysfs", "/sys").CombinedOutput()
	if err != nil {
		t.Logf("sysfs remount skipped: %v %s", err, out)
	}
}

// isolatedLoopbackOnly accepts a fresh namespace. The kernel may create its
// default down tunnels (gre0, gretap0, erspan0, ...) when the namespace is
// created, so the check is that nothing except loopback can carry traffic:
// every other interface is down and has no address.
func isolatedLoopbackOnly(interfaces []net.Interface) bool {
	found := false
	for _, iface := range interfaces {
		if iface.Name == "lo" {
			found = true
			continue
		}
		if iface.Flags&net.FlagUp != 0 {
			return false
		}
		addresses, err := iface.Addrs()
		if err != nil || len(addresses) != 0 {
			return false
		}
	}
	return found
}

type isolatedEgressTarget struct {
	tid  int
	port uint16
}

// startIsolatedTarget serves the probe target from a private network namespace
// on a locked OS thread. /ok answers 204, /bad answers 200, and /slow answers
// only after the probe deadline. It returns after the listener accepts, so the
// port is safe to read.
func startIsolatedTarget(t *testing.T, move func(tid int) error) *isolatedEgressTarget {
	t.Helper()
	thread := make(chan int, 1)
	released := make(chan struct{})
	setup := make(chan error, 1)
	port := make(chan uint16, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			thread <- 0
			setup <- err
			return
		}
		tid := unix.Gettid()
		thread <- tid
		// The parent moves target0 in and then releases the setup gate.
		<-released
		for range 500 {
			if _, err := net.InterfaceByName(isolatedTargetIf); err == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		for _, command := range [][]string{
			{"ip", "link", "set", "lo", "up"},
			{"ip", "addr", "add", isolatedTarget + "/24", "dev", isolatedTargetIf},
			{"ip", "link", "set", isolatedTargetIf, "up"},
		} {
			if output, err := exec.Command(command[0], command[1:]...).CombinedOutput(); err != nil {
				setup <- fmt.Errorf("%v: %w %s", command, err, output)
				return
			}
		}
		listener, err := net.Listen("tcp4", isolatedTarget+":0")
		if err != nil {
			setup <- err
			return
		}
		port <- uint16(listener.Addr().(*net.TCPAddr).Port)
		setup <- nil
		server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/ok":
				w.WriteHeader(http.StatusNoContent)
			case "/slow":
				time.Sleep(2 * time.Second)
				w.WriteHeader(http.StatusNoContent)
			default:
				w.WriteHeader(http.StatusOK)
			}
		})}
		_ = server.Serve(listener)
	}()
	target := &isolatedEgressTarget{}
	select {
	case target.tid = <-thread:
	case <-time.After(10 * time.Second):
		t.Fatal("isolated target namespace did not start")
	}
	if target.tid == 0 {
		t.Fatalf("isolated target namespace refused: %v", <-setup)
	}
	if err := move(target.tid); err != nil {
		t.Fatal(err)
	}
	close(released)
	select {
	case target.port = <-port:
	case err := <-setup:
		t.Fatalf("isolated target setup failed: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("isolated target listener did not start")
	}
	if err := <-setup; err != nil {
		t.Fatalf("isolated target setup failed: %v", err)
	}
	return target
}

func mustRunProbe(t *testing.T, device string, mark uint32, config domain.EgressProbeConfig) domain.EgressProbeResult {
	t.Helper()
	probe, err := New(device, mark, config)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	result, err := probe.Run(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !result.Valid() {
		t.Fatalf("probe produced invalid evidence: %+v", result)
	}
	return result
}

func hexMark(mark uint32) string { return fmt.Sprintf("0x%x", mark) }

// isolatedCounters reads the nft rule counters: the drop rule carries the
// policy mark and the accept rule carries the probe mark.
func isolatedCounters(t *testing.T, run func(string, ...string) string) (probe, policy uint64) {
	t.Helper()
	raw := run("nft", "-j", "list", "table", "inet", "swy_probe_test")
	var document struct {
		Nftables []struct {
			Rule *struct {
				Expr []json.RawMessage `json:"expr"`
			} `json:"rule"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(raw), &document); err != nil {
		t.Fatal(err)
	}
	for _, entry := range document.Nftables {
		if entry.Rule == nil {
			continue
		}
		var mark uint32
		var packets uint64
		drop := false
		for _, expression := range entry.Rule.Expr {
			var decoded struct {
				Match *struct {
					Left struct {
						Meta *struct {
							Key string `json:"key"`
						} `json:"meta"`
					} `json:"left"`
					Right uint32 `json:"right"`
				} `json:"match"`
				Counter *struct {
					Packets uint64 `json:"packets"`
				} `json:"counter"`
				Drop *struct{} `json:"drop"`
			}
			if json.Unmarshal(expression, &decoded) != nil {
				continue
			}
			if decoded.Match != nil && decoded.Match.Left.Meta != nil && decoded.Match.Left.Meta.Key == "mark" {
				mark = decoded.Match.Right
			}
			if decoded.Counter != nil {
				packets = decoded.Counter.Packets
			}
			if decoded.Drop != nil {
				drop = true
			}
		}
		switch {
		case mark == isolatedProbeMark && !drop:
			probe = packets
		case mark == isolatedPolicyMark && drop:
			policy = packets
		}
	}
	return probe, policy
}
