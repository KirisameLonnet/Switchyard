//go:build linux && switchyard_isolated_test

package openwrt

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"

	"switchyard/internal/compiler"
)

func TestDNSGateNativeGuardReadbackRejectsMissingProtection(t *testing.T) {
	parent := os.Getenv("SWITCHYARD_ISOLATED_PARENT_NET")
	if parent == "" {
		t.Skip("requires a new isolated network namespace")
	}
	current, err := os.Readlink("/proc/self/ns/net")
	ifaces, ifErr := net.Interfaces()
	if err != nil || ifErr != nil || os.Geteuid() != 0 || current == parent || len(ifaces) != 1 || ifaces[0].Name != "lo" {
		t.Fatal("refusing non-isolated namespace")
	}
	p, _ := dnsGateProgramFixture(t)
	fragment, err := compiler.RenderOpenWrtPolicy(p)
	if err != nil {
		t.Fatal(err)
	}
	nft := func(input []byte, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "nft", args...)
		cmd.Stdin = bytes.NewReader(input)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("isolated nft %v: %v %s", args, err, out)
		}
		return out
	}
	load := func(fragment []byte) {
		nft(append(append([]byte("table inet fw4 {\n"), fragment...), []byte("}\n")...), "-f", "-")
	}
	read := func(name string) fw4ChainDump {
		t.Helper()
		var dump fw4ChainDump
		if err := json.Unmarshal(nft(nil, "--stateless", "-j", "list", "chain", "inet", "fw4", name), &dump); err != nil {
			t.Fatal(err)
		}
		return dump
	}
	load(fragment)
	if err := verifyPolicyProgram(p, read("swy_roles"), read("swy_roles_cls")); err != nil {
		t.Logf("native forward: %s", nft(nil, "--stateless", "-j", "list", "chain", "inet", "fw4", "swy_roles"))
		want, _, _ := compiler.OpenWrtPolicyTransactions(p)
		t.Logf("expected transaction: %s", want)
		t.Fatalf("actual native gate rules not recognized: %v", err)
	}
	nft(nil, "delete", "table", "inet", "fw4")
	var altered []string
	for _, line := range strings.Split(string(fragment), "\n") {
		if !strings.Contains(line, ":dns-guard:") {
			altered = append(altered, line)
		}
	}
	load([]byte(strings.Join(altered, "\n")))
	if err := verifyPolicyProgram(p, read("swy_roles"), read("swy_roles_cls")); err == nil {
		t.Fatal("native guard removal was silently accepted")
	}
}
