//go:build linux

package egressshadow

import (
	"net/netip"
	"os"
	"strings"
	"testing"
)

// TestObserveProbeInNamespaceReadsTheKernelEgress proves the observation is
// native: the mark comes from the namespace's own ruleset, the path from a
// kernel lookup, and the result follows the kernel table rather than any
// candidate the caller supplied.
func TestObserveProbeInNamespaceReadsTheKernelEgress(t *testing.T) {
	if os.Getenv("SWITCHYARD_ISOLATED_PARENT_NET") == "" {
		t.Skip("requires an isolated user and network namespace")
	}
	namespace := os.Getenv("SWITCHYARD_SHADOW_NAMESPACE")
	if namespace == "" {
		t.Skip("requires the prepared shadow namespace")
	}
	actual, err := ObserveProbeInNamespace(namespace, Probe{
		Device: "lan", Source: netip.MustParseAddr("10.20.0.55"),
		Destination: netip.MustParseAddr("198.18.20.20"), Table: 203,
	}, func(nativeName string) (string, bool) {
		if nativeName == "tunB" {
			return "egress-b", true
		}
		return "", false
	})
	if err != nil {
		t.Fatal(err)
	}
	if actual.NativeName != "tunB" || actual.EgressID != "egress-b" || actual.Mark != 0xa2 || actual.Table != 0 {
		t.Fatalf("observed %+v", actual)
	}
}

// TestObserveProbeInNamespaceRestoresTheThread checks the probe returns the
// thread to its own namespace, so a later read cannot land in the lab netns.
func TestObserveProbeInNamespaceRestoresTheThread(t *testing.T) {
	if os.Getenv("SWITCHYARD_ISOLATED_PARENT_NET") == "" {
		t.Skip("requires an isolated user and network namespace")
	}
	namespace := os.Getenv("SWITCHYARD_SHADOW_NAMESPACE")
	if namespace == "" {
		t.Skip("requires the prepared shadow namespace")
	}
	before, err := os.Readlink("/proc/thread-self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ObserveProbeInNamespace(namespace, Probe{Device: "lan",
		Source: netip.MustParseAddr("10.20.0.55"), Destination: netip.MustParseAddr("198.18.20.20"),
		Table: 203}, func(string) (string, bool) { return "x", true }); err != nil {
		t.Fatal(err)
	}
	after, err := os.Readlink("/proc/thread-self/ns/net")
	if err != nil || after != before {
		t.Fatalf("thread namespace %q became %q", before, after)
	}
}

// TestObserveProbeInNamespaceRefusesAnUnmarkedDevice proves an unnameable native
// egress is an error, never a match against a candidate name.
func TestObserveProbeInNamespaceRefusesAnUnmarkedDevice(t *testing.T) {
	if os.Getenv("SWITCHYARD_ISOLATED_PARENT_NET") == "" {
		t.Skip("requires an isolated user and network namespace")
	}
	namespace := os.Getenv("SWITCHYARD_SHADOW_NAMESPACE")
	if namespace == "" {
		t.Skip("requires the prepared shadow namespace")
	}
	_, err := ObserveProbeInNamespace(namespace, Probe{Device: "lan",
		Source: netip.MustParseAddr("10.20.0.55"), Destination: netip.MustParseAddr("198.18.20.20"),
		Table: 203}, func(nativeName string) (string, bool) { return "", false })
	if err == nil {
		t.Fatal("an unnameable native egress was accepted")
	}
	if !strings.Contains(err.Error(), "names no published egress") {
		t.Fatalf("unexpected error: %v", err)
	}
}
