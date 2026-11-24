//go:build linux && switchyard_isolated_test

package linuxnft

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func TestIsolatedKernelGeneration(t *testing.T) {
	nft := isolatedNFTCommand(t)
	nft(`add table inet switchyard_test
add chain inet switchyard_test tenant_a
add chain inet switchyard_test unrelated
add rule inet switchyard_test tenant_a ip saddr 198.51.100.0/24 drop
`, "-f", "-")
	generation := func() uint32 {
		t.Helper()
		conn, err := openNFT(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		value, err := readGeneration(conn)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	replace := func(gen uint32, program domain.LinuxBlockProgram) error {
		t.Helper()
		conn, err := openNFT(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		return replaceBlockChain(conn, gen, program)
	}
	chain := func(name string) []byte {
		return nft("", "-j", "list", "chain", "inet", "switchyard_test", name)
	}
	program := domain.LinuxBlockProgram{Table: "switchyard_test", Chain: "tenant_a", Drop: []domain.LinuxForwardBlock{
		{SubjectID: "first", Interface: "router_in", Source: netip.MustParsePrefix("192.0.2.2/32")},
		{SubjectID: "second", Interface: "router_in", Source: netip.MustParsePrefix("2001:db8:1::/64")},
	}}
	prior := chain("tenant_a")
	stale := generation()
	nft("add rule inet switchyard_test unrelated ip saddr 203.0.113.0/24 drop\n", "-f", "-")
	unrelated := chain("unrelated")
	if err := replace(stale, program); !errors.Is(err, ErrDrift) {
		t.Fatalf("expected atomic kernel generation conflict, got %v", err)
	}
	if !bytes.Equal(prior, chain("tenant_a")) || !bytes.Equal(unrelated, chain("unrelated")) {
		t.Fatal("stale replacement modified a chain")
	}
	if err := replace(generation(), program); err != nil {
		t.Fatalf("fresh native replacement: %v", err)
	}
	got := chain("tenant_a")
	if bytes.Contains(got, []byte("198.51.100.0")) || !bytes.Contains(got, []byte("192.0.2.2")) ||
		!bytes.Contains(got, []byte("2001:db8:1::")) || bytes.Count(got, []byte("router_in")) != 2 ||
		bytes.Count(got, []byte("\"drop\"")) != 2 || !bytes.Equal(unrelated, chain("unrelated")) {
		t.Fatalf("native replacement readback mismatch: %s", got)
	}
	if installed, err := matchesBlockRules(program, got); err != nil || !installed {
		t.Fatalf("program did not match exact kernel readback: %v: %s", err, got)
	}
	t.Log("the Linux kernel rejected stale generation atomically and applied the fresh IPv4/IPv6 chain replacement")
}

func isolatedNFTCommand(t *testing.T) func(string, ...string) []byte {
	t.Helper()
	parent := os.Getenv("SWITCHYARD_ISOLATED_PARENT_NET")
	if parent == "" {
		t.Skip("requires an isolated user and network namespace")
	}
	interfaces, ifErr := net.Interfaces()
	namespace, nsErr := os.Readlink("/proc/self/ns/net")
	rawMap, mapErr := os.ReadFile("/proc/self/uid_map")
	uidMap := strings.Fields(string(rawMap))
	mapped, uidErr := strconv.ParseUint(os.Getenv("SWITCHYARD_ISOLATED_UID"), 10, 32)
	if os.Geteuid() != 0 || uidErr != nil || mapped == 0 || nsErr != nil || namespace == parent || mapErr != nil ||
		len(uidMap) != 3 || uidMap[0] != "0" || uidMap[1] != strconv.FormatUint(mapped, 10) || uidMap[2] != "1" ||
		ifErr != nil || len(interfaces) != 1 || interfaces[0].Flags&net.FlagLoopback == 0 {
		t.Fatal("unexpected test namespace")
	}
	nft := func(input string, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "nft", args...)
		cmd.Stdin = strings.NewReader(input)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("isolated nft command failed: %v: %s", err, out)
		}
		return out
	}
	if rules := nft("", "list", "ruleset"); len(bytes.TrimSpace(rules)) != 0 {
		t.Fatal("network namespace must start with an empty ruleset")
	}
	return nft
}
