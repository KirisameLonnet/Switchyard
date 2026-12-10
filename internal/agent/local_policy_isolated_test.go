//go:build linux && switchyard_isolated_test

package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

// TestIsolatedLocalPolicyRecordRoundTrip proves a signed local policy survives
// a journal restart and that a tampered record is refused.
func TestIsolatedLocalPolicyRecordRoundTrip(t *testing.T) {
	work := os.Getenv("SWITCHYARD_LOCAL_POLICY_WORK")
	if work == "" {
		t.Skip("run internal/integration/linux/test_local_policy_isolated.sh")
	}
	directory := filepath.Join(work, "journal-record")
	if err := os.Mkdir(directory, 0700); err != nil && !os.IsExist(err) {
		t.Fatal(err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	executor := RoutedExecutor{JournalDirectory: directory}
	permit := localPolicyTestPermit()
	policy := localPolicyTestPolicy(t)
	positions := map[string]domain.SelectorPosition{policy.Selectors[0].ID: 1}
	if err := executor.RecordLocalPolicy(permit, policy, positions, key); err != nil {
		t.Fatal(err)
	}
	// A fresh executor reads the record as if the process restarted.
	restarted := RoutedExecutor{JournalDirectory: directory}
	read, positions, ok := restarted.LocalPolicyRecord(permit, key)
	if !ok || len(read.Routes) != 1 || positions[policy.Selectors[0].ID] != 1 {
		t.Fatalf("signed local policy did not survive restart: %+v %v", positions, ok)
	}
	if _, _, ok := restarted.LocalPolicyRecord(localPolicyOtherPermit(), key); ok {
		t.Fatal("a different activation read the stored local policy")
	}
	// Tamper with the stored routes: the signature no longer matches.
	journal, err := openNodeJournalRaw(directory)
	if err != nil {
		t.Fatal(err)
	}
	var record linuxLocalPolicyRecord
	if found, err := journal.readRecord(linuxLocalPolicyFile, routeStageJournalLimit, &record); err != nil || !found {
		t.Fatalf("read stored local policy: %v", err)
	}
	record.Policy.Routes[0].Destination = netip.MustParseAddr("1.1.1.1")
	if err := journal.writeRecord(linuxLocalPolicyFile, routeStageJournalLimit, record); err != nil {
		t.Fatal(err)
	}
	journal.close()
	if _, _, ok := restarted.LocalPolicyRecord(permit, key); ok {
		t.Fatal("tampered local policy record was accepted")
	}
}

// TestIsolatedLocalPolicyRestoreRejectsForeignSelector proves the restore path
// refuses a stored policy whose selector group is not the activation's.
func TestIsolatedLocalPolicyRestoreRejectsForeignSelector(t *testing.T) {
	work := os.Getenv("SWITCHYARD_LOCAL_POLICY_WORK")
	if work == "" {
		t.Skip("run internal/integration/linux/test_local_policy_isolated.sh")
	}
	directory := filepath.Join(work, "journal-foreign")
	if err := os.Mkdir(directory, 0700); err != nil && !os.IsExist(err) {
		t.Fatal(err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	policy := localPolicyTestPolicy(t)
	activation := domain.LinuxRoutedProgram{Selectors: []domain.LinuxSelectorGroup{{ID: "ffffffffffffffff"}}}
	executor := RoutedExecutor{JournalDirectory: directory}
	if _, err := executor.RestoreLocalPolicy(context.Background(), activation, policy, nil); err == nil {
		t.Fatal("restore accepted a local policy with a foreign selector group")
	}
	_ = key
}

func localPolicyTestPolicy(t *testing.T) domain.LinuxLocalPolicy {
	t.Helper()
	uid := uint32(0)
	egresses := []compiler.LinuxLocalEgress{
		{ID: "tun-a", LeaseID: "routed-a", Interface: "tunA", Gateway: netip.MustParseAddr("198.51.100.1"), Mark: 0x11, Mask: 0xff, Table: 101},
		{ID: "tun-b", LeaseID: "routed-b", Interface: "tunB", Gateway: netip.MustParseAddr("203.0.113.1"), Mark: 0x12, Mask: 0xff, Table: 102},
	}
	policy, err := compiler.ResolveLinuxLocalPolicy(domain.LinuxLocalPolicy{ProbeMark: 0x5eed,
		UnderlayPrefixes: []netip.Prefix{netip.MustParsePrefix("82.139.215.229/32")},
		Classes: []domain.LinuxLocalPolicyClass{{ID: "resolver", Family: domain.PathIPv4,
			Destinations: []netip.Prefix{netip.MustParsePrefix("9.9.9.9/32")}, Protocols: []uint8{17},
			DestinationPorts: []domain.PortRange{{First: 53, Last: 53}}, SocketOwnerUID: &uid,
			Egresses: []string{"tun-a", "tun-b"}}}}, egresses)
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

func localPolicyTestPermit() domain.RouteStagePermit {
	assignment := domain.RouteStageAssignment{Scope: domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "router", NamespaceID: "root"},
		Platform: "linux", AuthorityID: "authority", Epoch: "epoch-1", AuthorityGeneration: 1, Fence: 1,
		Release: domain.RouteStageRelease{ResourceID: "policy", WorkID: "work-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			Revision: 1, InputGeneration: 1, PlanHash: hex64("b"), ArtifactDigest: hex64("c")},
		ProjectedArtifactDigest: hex64("d")}
	return domain.RouteStagePermit{SchemaVersion: domain.RouteStagePermitVersion, Assignment: assignment,
		Target: domain.RouteStageIdentity{Scope: assignment.Scope, Platform: "linux", StepID: hex64("e"),
			Stage: domain.ActivateIngress, ProgramDigest: hex64("f")},
		AttemptFence: 1, OperationID: "local-policy-op",
		IssuedAt:  time.Now().Add(-time.Minute).UTC().Format(time.RFC3339Nano),
		ExpiresAt: time.Now().Add(time.Minute).UTC().Format(time.RFC3339Nano)}
}

func localPolicyOtherPermit() domain.RouteStagePermit {
	permit := localPolicyTestPermit()
	permit.OperationID = "another-op"
	return permit
}

func hex64(ch string) string {
	out := make([]byte, 64)
	for i := range out {
		out[i] = ch[0]
	}
	return string(out)
}
