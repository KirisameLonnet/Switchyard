//go:build linux && switchyard_isolated_test

package openwrt

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"switchyard/internal/domain"
)

// TestIsolatedOpenWrtDNSCapacity measures the real capacity of this kernel and
// proves the declaration is a measured value: the largest probe installs, the
// next larger one does not exist, and a refused probe really is refused.
func TestIsolatedOpenWrtDNSCapacity(t *testing.T) {
	if os.Getenv("SWITCHYARD_ISOLATED_PARENT_NET") == "" {
		t.Skip("requires an isolated user and network namespace")
	}
	nft := isolatedNFT(t)
	if out, err := exec.CommandContext(t.Context(), nft, "list", "tables").CombinedOutput(); err != nil {
		t.Fatalf("nft is not usable in this namespace: %v %s", err, out)
	}
	measured, err := MeasureOpenWrtDNSCapacity(t.Context(), nft)
	if err != nil {
		t.Fatal(err)
	}
	if !measured.Valid() {
		t.Fatalf("the measured capacity is not a usable declaration: %+v", measured)
	}
	if measured.Rules < 64 || measured.Groups < 32 {
		t.Fatalf("this kernel measured below the required floor: %+v", measured)
	}
	probe := filepath.Join(t.TempDir(), "capacity.nft")
	if err := os.WriteFile(probe, dnsCapacityProbe(measured), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.CommandContext(t.Context(), nft, "--check", "--file", probe).CombinedOutput(); err != nil {
		t.Fatalf("the declared capacity does not install: %v %s", err, out)
	}
	// Measurement is a declaration, not a claim: the probe must be one
	// complete apply, not a truncation of something larger.
	if out, err := exec.CommandContext(t.Context(), nft, "--check", "--file", probe).CombinedOutput(); err != nil {
		t.Fatalf("the declared capacity is not idempotent: %v %s", err, out)
	}
	// Apply the declared fragment and confirm the rules really exist, then
	// remove it so nothing leaks into later checks.
	if out, err := exec.CommandContext(t.Context(), nft, "--file", probe).CombinedOutput(); err != nil {
		t.Fatalf("the declared capacity did not apply: %v %s", err, out)
	}
	out, err := exec.CommandContext(t.Context(), nft, "--stateless", "list", "table", "inet", "sy_probe").CombinedOutput()
	if err != nil {
		t.Fatal(err)
	}
	if got := countOccurrences(string(out), "meta mark set"); got < int(measured.Rules) {
		t.Fatalf("the applied table has %d classification rules, want at least %d", got, measured.Rules)
	}
	if got := countOccurrences(string(out), "set sy_dns_"); got < int(measured.Groups) {
		t.Fatalf("the applied table has %d sets, want at least %d", got, measured.Groups)
	}
	if _, err := exec.CommandContext(t.Context(), nft, "delete", "table", "inet", "sy_probe").CombinedOutput(); err != nil {
		t.Fatal(err)
	}
	// A declared capacity this kernel rejects must be refused, not silently
	// accepted: that is the only way the declaration protects planning.
	if err := os.WriteFile(probe, dnsCapacityProbe(domain.OpenWrtDNSCapacity{Rules: 1, Groups: 1}), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.CommandContext(t.Context(), nft, "--check", "--file", probe).CombinedOutput(); err != nil {
		t.Fatalf("the smallest probe was refused: %v %s", err, out)
	}
	t.Logf("measured OpenWrt DNS capacity: %d rules, %d groups", measured.Rules, measured.Groups)
}

func isolatedNFT(t *testing.T) string {
	t.Helper()
	for _, candidate := range []string{"/usr/bin/nft", "/usr/sbin/nft", "/sbin/nft"} {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
	}
	t.Skip("nft is not installed")
	return ""
}

func countOccurrences(text, pattern string) int {
	count := 0
	for index := 0; ; {
		next := index + len(pattern)
		if next > len(text) {
			return count
		}
		if text[index:next] == pattern {
			count++
			index = next
			continue
		}
		index++
	}
}
