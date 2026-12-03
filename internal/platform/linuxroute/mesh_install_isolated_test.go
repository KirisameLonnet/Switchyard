//go:build linux && switchyard_isolated_test

package linuxroute

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"switchyard/internal/domain"
)

func TestOwnedMeshEgressInstallsAndRollsBackOnlyItsSlots(t *testing.T) {
	parent := os.Getenv("SWITCHYARD_ISOLATED_PARENT_NET")
	if parent == "" {
		t.Skip("requires an isolated Linux network namespace")
	}
	current, nsErr := os.Readlink("/proc/self/ns/net")
	ifaces, ifErr := net.Interfaces()
	if os.Geteuid() != 0 || nsErr != nil || current == parent || ifErr != nil || len(ifaces) != 1 || ifaces[0].Name != "lo" {
		t.Fatal("requires a new isolated loopback-only namespace")
	}
	ip := func(args ...string) string {
		t.Helper()
		output, err := exec.CommandContext(t.Context(), "ip", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("isolated ip %v: %v (%s)", args, err, output)
		}
		return string(output)
	}
	ip("link", "add", "in", "type", "veth", "peer", "name", "peer-in")
	ip("link", "add", "exit", "type", "veth", "peer", "name", "peer-exit")
	for _, iface := range []string{"in", "peer-in", "exit", "peer-exit"} {
		ip("link", "set", iface, "up")
	}
	ip("addr", "add", "192.0.2.1/24", "dev", "in")
	ip("addr", "add", "198.51.100.1/24", "dev", "exit")
	packets := exec.CommandContext(t.Context(), "sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.in.rp_filter=0")
	if out, err := packets.CombinedOutput(); err != nil {
		t.Fatalf("could not enable the isolated route: %v (%s)", err, out)
	}
	var ns unix.Stat_t
	if err := unix.Stat("/proc/thread-self/ns/net", &ns); err != nil {
		t.Fatal(err)
	}
	pool := domain.LinuxMeshPool{TableFirst: 50000, PriorityFirst: 10000, MarkMask: 0xf00, Slots: 4}
	slot, ok := pool.Slot(0)
	if !ok {
		t.Fatal("invalid test pool")
	}
	program := domain.LinuxRoutedProgram{NodeID: "node", NamespaceID: "root", ManagedSources: []domain.LinuxForwardBlock{
		{SubjectID: "device", Interface: "in", Source: netip.MustParsePrefix("192.0.2.42/32")},
	}, Routes: []domain.LinuxRouteSelection{{
		MeshOwned: true, Ingress: "in", Egress: "exit", Source: netip.MustParseAddr("192.0.2.42"),
		Destination: netip.MustParseAddr("203.0.113.80"), Gateway: netip.MustParseAddr("198.51.100.2"), MaxPacketBytes: 1280,
		Mark: slot.Mark, Mask: slot.Mask, Table: slot.Table, LookupPriority: slot.LookupPriority, TerminalPriority: slot.TerminalPriority,
	}}}
	install := func(owned bool, record func() error, auth func(context.Context) error) error {
		return InstallOwnedMeshEgress(t.Context(), uint64(ns.Dev), ns.Ino, program, []domain.LinuxMeshSlot{slot}, pool, owned, record, auth)
	}
	allow := func(context.Context) error { return nil }
	failRecord := func() error { t.Error("unexpected native intent write"); return ErrMeshLease }
	ip("route", "add", "203.0.113.99/32", "via", "198.51.100.2", "dev", "exit", "table", "50000")
	if err := install(false, failRecord, allow); err == nil || !strings.Contains(ip("route", "show", "table", "50000"), "203.0.113.99") {
		t.Fatal("a foreign table was changed or accepted")
	}
	ip("route", "del", "203.0.113.99/32", "table", "50000")
	recorded := false
	record := func() error { recorded = true; return nil }
	verifyCount := 0
	expire := func(context.Context) error {
		verifyCount++
		if verifyCount == 3 {
			return errors.New("authorization expired mid-stage")
		}
		return nil
	}
	if err := install(false, record, expire); err == nil || !recorded ||
		strings.Contains(ip("rule", "show"), "10001:") {
		t.Fatal("partial installation left its new terminal rule behind")
	}
	if err := install(true, func() error { return nil }, allow); err != nil {
		// A retry already has a durable local intent from the failed attempt.
		t.Fatal(err)
	}
	observation, err := InspectEgressProgram(t.Context(), program, uint64(ns.Dev), ns.Ino)
	if err != nil || observation.PairCount != 1 {
		t.Fatal("the kernel did not select the owned route using the reserved mark", err)
	}
	if err := install(true, failRecord, allow); err != nil {
		t.Fatal("exact replay changed or rejected confirmed resources", err)
	}
	retire := func(auth func(context.Context) error) error {
		return RetireOwnedMeshEgress(t.Context(), uint64(ns.Dev), ns.Ino, program, []domain.LinuxMeshSlot{slot}, pool, auth)
	}
	verifyCount = 1
	if err := retire(expire); err == nil || !strings.Contains(ip("rule", "show"), "10001:") ||
		strings.Contains(ip("rule", "show"), "10000:") {
		t.Fatal("interrupted retirement must remove the lookup first and retain the terminal rule")
	}
	if err := retire(allow); err != nil || strings.Contains(ip("rule", "show"), "10001:") {
		t.Fatal("retirement did not resume from its exact partial state", err)
	}
	if err := retire(allow); err != nil {
		t.Fatal("retirement did not accept already absent resources", err)
	}
	if err := install(true, func() error { return nil }, allow); err != nil {
		t.Fatal("the same owned slot could not be reinstalled", err)
	}
	ip("route", "replace", "203.0.113.80/32", "via", "198.51.100.3", "dev", "exit", "table", "50000")
	if err := install(true, failRecord, allow); err == nil || !strings.Contains(ip("route", "show", "table", "50000"), "198.51.100.3") {
		t.Fatal("retry took ownership of replacement route")
	}
	if err := retire(allow); err == nil || !strings.Contains(ip("route", "show", "table", "50000"), "198.51.100.3") ||
		!strings.Contains(ip("rule", "show"), "10000:") {
		t.Fatal("retirement modified the lease after a foreign route replacement")
	}
	t.Log("confirmed mark lookup, exclusivity, rollback, resumed retirement and preservation of a foreign replacement in the real Linux kernel")
}
