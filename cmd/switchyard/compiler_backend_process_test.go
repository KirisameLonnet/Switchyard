package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

// Complete the cross-process matrix for the scoped and OpenWrt backends.
// Native installation has its own existing records; this checks only the
// shipped compiler's complete bytes for identical frozen inputs.
func TestRemainingBackendFixedInputsAcrossProcesses(t *testing.T) {
	cli := os.Getenv("SWITCHYARD_COMPILER_MATRIX_CLI")
	if cli == "" {
		t.Skip("set SWITCHYARD_COMPILER_MATRIX_CLI to a built switchyard binary")
	}
	encode := func(value any) string {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	scoped := compileFixtureFiles()
	scoped["capabilities"] = strings.Replace(scoped["capabilities"], compiler.CapabilitiesCompileSchema, compiler.ScopedBlockCapabilitiesSchema, 1)
	var inventory map[string]json.RawMessage
	if err := json.Unmarshal([]byte(scoped["inventory"]), &inventory); err != nil {
		t.Fatal(err)
	}
	inventory["schemaVersion"] = json.RawMessage(encode(compiler.ScopedBlockInventorySchema))
	inventory["scope"] = json.RawMessage(`{"schemaVersion":"switchyard.linux-block-scope.v1","internetDestinations":["0.0.0.0/0","::/0"],"internalDestinations":["198.51.100.10/32","2001:db8::10/128"],"managementDestinations":["198.51.100.20/32","2001:db8::20/128"]}`)
	scoped["inventory"] = encode(inventory)
	routed := openWrtCompileFixtureFiles()
	digest := strings.Repeat("b", 64)
	program := domain.OpenWrtRoutedProgram{SchemaVersion: domain.OpenWrtRoutedProgramVersion,
		Lease: domain.OpenWrtForwardLease{LeaseID: "edge_a", NetworkInterface: "guest-lan"}, Ingress: "eth0", Egress: "eth1", Mark: 0x100, Mask: 0xff00,
		Sources: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24"), netip.MustParsePrefix("2001:db8:1::/64")},
		Pairs: []domain.OpenWrtRoutedPair{
			{Source: netip.MustParseAddr("10.0.0.42"), Destination: netip.MustParseAddr("203.0.113.20"), Gateway: netip.MustParseAddr("198.51.100.2")},
			{Source: netip.MustParseAddr("2001:db8:1::42"), Destination: netip.MustParseAddr("2001:db8:99::20"), Gateway: netip.MustParseAddr("2001:db8:2::2")},
		}}
	preparation := domain.OpenWrtRoutedPreparation{SchemaVersion: domain.OpenWrtRoutedProgramVersion, Program: program,
		Expected:   domain.OpenWrtForwardBlockPrior{L3Device: "eth0", NetworkDigest: digest, FirewallDigest: digest, DefinitionsDigest: digest, JumpDigest: digest, ActiveChainDigest: digest},
		PathDigest: digest, RoutingDigest: digest, ReplyDigest: digest, ClassifierJumpDigest: digest, ActiveClassifierDigest: digest, CandidateFW4Digest: digest}
	hashBytes := func(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }
	preparation.Expected.DefinitionsDigest = hashBytes(compiler.RenderOpenWrtFW4Block(compiler.OpenWrtRoutedBlockingBase(preparation)))
	preparation.CandidateDefinitionsDigest = hashBytes(compiler.RenderOpenWrtFW4Routed(program))
	routed["capabilities"] = encode(map[string]any{"schemaVersion": compiler.OpenWrtRoutedCapabilitiesSchema,
		"node": compiler.OpenWrtRoutedCapability{NodeID: "node-1", NamespaceID: "namespace-1", OwnerTenant: "tenant-a", System: "25.12.6", Target: "x86/64", EgressID: "egress-a", PreviousReceiptDigest: digest, Preparation: preparation}})
	routed["intent"] = `{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant-a","defaultAction":{"kind":"block"},"addressGroups":[],"rules":[{"id":"pairs","order":10,"match":{"sources":["10.0.0.42/32","2001:db8:1::42/128"],"destinations":["203.0.113.20/32","2001:db8:99::20/128"]},"action":{"kind":"route","egress":"egress-a"}}]}`
	for _, row := range []struct {
		name, version string
		files         map[string]string
	}{
		{"linux-block", compiler.LinuxBlockReleaseCompiler, compileFixtureFiles()},
		{"linux-scoped-block", compiler.LinuxScopedBlockReleaseCompiler, scoped},
		{"openwrt-block", compiler.OpenWrtBlockReleaseCompiler, openWrtCompileFixtureFiles()},
		{"openwrt-routed", compiler.OpenWrtRoutedReleaseCompiler, routed},
	} {
		t.Run(row.name, func(t *testing.T) {
			want, err := runVersionedCompileFixture(t, row.version, row.files)
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			names := []string{"intent", "inventory", "capabilities", "rule-sources"}
			for _, name := range names {
				if err := os.WriteFile(filepath.Join(dir, name+".json"), []byte(row.files[name]), 0600); err != nil {
					t.Fatal(err)
				}
			}
			for i := range names {
				order := slices.Concat(names[i:], names[:i])
				if i%2 != 0 {
					slices.Reverse(order)
				}
				args := []string{"compile", "--tenant", "tenant-a", "--compiler-version", row.version}
				for _, name := range order {
					args = append(args, "--"+name, filepath.Join(dir, name+".json"), "--"+name+"-version", name+"-v1")
				}
				got, err := exec.CommandContext(t.Context(), cli, args...).CombinedOutput()
				if err != nil || !bytes.Equal(got, want) {
					t.Fatalf("independent process %d changed fixed input artifact: %v (%s)", i, err, got)
				}
			}
			var identity struct{ PlanHash string }
			if err := json.Unmarshal(want, &identity); err != nil {
				t.Fatal(err)
			}
			t.Logf("4 independent processes reproduced PlanHash %s and complete artifact %s", identity.PlanHash, hashBytes(bytes.TrimSpace(want)))
		})
	}
}
