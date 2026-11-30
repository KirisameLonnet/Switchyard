//go:build linux && switchyard_isolated_test

package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/linuxnft"
)

func TestIsolatedRoleBindingInstallation(t *testing.T) {
	work, sender := os.Getenv("SWITCHYARD_BINDING_WORK"), os.Getenv("SWITCHYARD_BINDING_SENDER")
	if work == "" || sender == "" {
		t.Skip("run internal/integration/linux/test_block_isolated.sh binding")
	}
	if os.Geteuid() != 0 {
		t.Fatal("isolated mapped root required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	nftPath, err := exec.LookPath("nft")
	if err != nil {
		t.Fatal(err)
	}
	nft := func(input string, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(ctx, nftPath, args...)
		cmd.Stdin = strings.NewReader(input)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("nft %v: %s %v", args, out, err)
		}
		return out
	}
	chain := func() []byte { return nft("", "-j", "list", "chain", "inet", "switchyard_test", "tenant_a") }
	probe := func(address string, allow bool) {
		t.Helper()
		source, wait := "192.0.2.2", "1"
		if strings.Contains(address, ":") {
			source = "2001:db8:1::2"
		}
		if allow {
			wait = "3"
		}
		cmd := exec.CommandContext(ctx, "nsenter", "--target", sender, "--net", "ping", "-n", "-I", source, "-c", "1", "-W", wait, address)
		out, err := cmd.CombinedOutput()
		if (err == nil) != allow {
			t.Fatalf("packet %s allow=%v: %s %v", address, allow, out, err)
		}
	}
	encode := func(v any) []byte {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	snapshot := func(kind domain.SnapshotKind, v any) domain.Snapshot {
		raw := encode(v)
		return domain.Snapshot{Kind: kind, Version: "native-v1", Digest: bindingHash(raw), Content: raw}
	}
	subject := domain.RoleBindingSubject{TenantID: "tenant-a", NodeID: "router", IngressPointID: "native-access", SubjectID: "whole-native-ingress"}
	resource := domain.RoleBindingResourceID(subject)
	nft(fmt.Sprintf("flush chain inet switchyard_test installed_forward\ndelete chain inet switchyard_test tenant_a\nadd chain inet switchyard_test tenant_a { comment %q; }\nadd rule inet switchyard_test installed_forward jump tenant_a\n", "switchyard:"+resource), "-f", "-")
	scope := domain.InventoryObservationScope{NodeRecoveryScope: domain.NodeRecoveryScope{TenantID: subject.TenantID, NodeID: subject.NodeID, NamespaceID: "test-router"}, IngressPointID: subject.IngressPointID}
	ref := domain.InventoryInterfaceReference{Scope: scope, Source: domain.InventorySource{Kind: domain.InventoryLinuxNetlink, NativeKey: "native-collector"}, InterfaceID: "native-interface-id"}
	boundaries := domain.LinuxBlockScope{SchemaVersion: domain.LinuxBlockScopeVersion, InternetDestinations: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8:2::/64")},
		InternalDestinations:   []netip.Prefix{netip.MustParsePrefix("198.51.100.10/32"), netip.MustParsePrefix("198.51.100.30/32"), netip.MustParsePrefix("2001:db8:2::10/128"), netip.MustParsePrefix("2001:db8:2::30/128")},
		ManagementDestinations: []netip.Prefix{netip.MustParsePrefix("198.51.100.20/32"), netip.MustParsePrefix("2001:db8:2::20/128")}}
	version := strings.TrimPrefix(strings.Fields(string(nft("", "--version")))[1], "v")
	node := map[string]any{"nodeId": subject.NodeID, "namespaceId": scope.NamespaceID, "platform": "linux", "nftVersion": version, "inetForward": true, "ownerTenant": subject.TenantID, "leaseId": resource, "table": "switchyard_test", "chain": "tenant_a", "baseDigest": bindingHash(chain())}
	inputs := domain.CompilationInputs{TenantID: subject.TenantID, ResourceID: resource, Generation: 1,
		Inventory:    snapshot(domain.SnapshotInventory, map[string]any{"schemaVersion": compiler.ScopedBlockInventorySchema, "complete": true, "scope": boundaries, "ingress": []any{map[string]any{"tenantId": subject.TenantID, "subjectId": subject.SubjectID, "nodeId": subject.NodeID, "namespaceId": scope.NamespaceID, "interface": "router_in", "sources": []string{"0.0.0.0/0", "::/0"}}}}),
		Capabilities: snapshot(domain.SnapshotCapabilities, map[string]any{"schemaVersion": compiler.ScopedBlockCapabilitiesSchema, "nodes": []any{node}}),
		Sources:      snapshot(domain.SnapshotSources, map[string]any{"schemaVersion": compiler.RuleSourcesCompileSchema, "tenantId": subject.TenantID, "sources": []string{}}),
		RoleBinding:  &domain.RoleBindingAggregateAssignment{SchemaVersion: domain.RoleBindingAggregateAssignmentVersion, Subject: subject, Interface: ref, ConfirmationRevision: 1}}
	policy := snapshot(domain.SnapshotIntent, map[string]any{"schemaVersion": "switchyard.intent.v1", "tenantId": subject.TenantID, "defaultAction": map[string]string{"kind": "block"}, "rules": []any{}, "addressGroups": []any{}})
	policyRef := domain.RoleBindingPolicy{TenantID: subject.TenantID, ResourceID: "blocked-package", Revision: 1, Digest: policy.Digest}
	policy.Version = compiler.RoleBindingPolicySnapshotVersion(policyRef)
	binding := domain.RoleBindingIntent{SchemaVersion: domain.RoleBindingIntentVersion, Subject: subject, Managed: true, Policy: &policyRef, Management: &domain.RoleBindingManagement{Interface: ref, ConfirmationRevision: 1, Visibility: domain.SubjectAggregate, InternetDestinations: boundaries.InternetDestinations, InternalDestinations: boundaries.InternalDestinations, ManagementDestinations: boundaries.ManagementDestinations}}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer := domain.NodeRecoverySigner{Scope: scope.NodeRecoveryScope, PublicKey: base64.RawURLEncoding.EncodeToString(pub)}
	var stat unix.Stat_t
	if err := unix.Stat("/proc/thread-self/ns/net", &stat); err != nil {
		t.Fatal(err)
	}
	lease := linuxnft.BlockLease{TenantID: subject.TenantID, NodeID: subject.NodeID, Namespace: scope.NamespaceID, Device: uint64(stat.Dev), Inode: stat.Ino, LeaseID: resource, Table: "switchyard_test", Chain: "tenant_a", HookChain: "installed_forward", Priority: 0}
	directory := filepath.Join(work, "binding-journal")
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	var previous *domain.RoleBindingVersion
	var receipt *domain.SignedRoleBindingInstallation
	var assigned domain.RoleBindingAssignment
	compile := func(revision uint64) {
		t.Helper()
		var policyInput *domain.Snapshot
		if binding.Managed {
			policyInput = &policy
		}
		raw, hash, err := compiler.CompileRoleBindingRelease(inputs, revision, encode(binding), previous, policyInput)
		if err != nil {
			t.Fatal(err)
		}
		p := domain.RoleBindingPlanPermit{SchemaVersion: domain.RoleBindingPermitVersion, TenantID: subject.TenantID, NodeID: subject.NodeID, NamespaceID: scope.NamespaceID, ResourceID: resource, WorkID: fmt.Sprintf("work-%d", revision), TargetRevision: revision, InputGeneration: inputs.Generation, PlanHash: hash, ArtifactDigest: bindingHash(raw), AuthorityEpoch: "kernel-test-epoch", AuthorityGeneration: 1, NodeFence: revision, OperationID: fmt.Sprintf("native-binding-%d", revision), ExpiresAt: time.Now().UTC().Add(2 * time.Minute).Truncate(time.Second).Format(time.RFC3339)}
		if receipt != nil {
			p.NodeFence = receipt.Installation.Permit.NodeFence + 1
			p.ExpectedCurrentRevision = receipt.Installation.Permit.TargetRevision
			p.PreviousReceiptSHA256 = bindingHash(encode(receipt))
		}
		assigned = domain.RoleBindingAssignment{Permit: p, Artifact: raw, Predecessor: receipt}
	}
	authorize := func(context.Context) (domain.RoleBindingAssignment, error) { return assigned, nil }
	apply := func() domain.SignedRoleBindingInstallation {
		t.Helper()
		r, err := ApplyRoleBinding(ctx, directory, nftPath, lease, "kernel-test-authority", signer, key, authorize)
		if err != nil || r.Verify("kernel-test-authority", signer) != nil || r.Installation.ObservedDigest != bindingHash(chain()) {
			t.Fatalf("controlled native binding: %+v %v", r, err)
		}
		return r
	}
	probe("198.51.100.2", true)
	probe("2001:db8:2::2", true)
	compile(1)
	first := apply()
	if replay := apply(); replay != first {
		t.Fatal("native receipt changed on replay")
	}
	beforeRenewal := chain()
	oldAttempt := assigned
	assigned.Permit.NodeFence++
	assigned.Permit.OperationID = "native-binding-renewal"
	first = apply()
	if !bytes.Equal(beforeRenewal, chain()) || first.Installation.Permit.NodeFence != 2 {
		t.Fatal("renewal rewrote an already installed native target")
	}
	saved, found, err := ReadRoleBindingReceipt(directory, resource, "kernel-test-authority", signer)
	if err != nil || !found || saved != first {
		t.Fatalf("renewed durable receipt was not recoverable: %v", err)
	}
	currentAttempt := assigned
	assigned = oldAttempt
	if _, err := ApplyRoleBinding(ctx, directory, nftPath, lease, "kernel-test-authority", signer, key, authorize); !errors.Is(err, ErrBlockState) || !bytes.Equal(beforeRenewal, chain()) {
		t.Fatalf("older attempt bypassed the local fence: %v", err)
	}
	assigned = currentAttempt
	probe("198.51.100.2", false)
	probe("2001:db8:2::2", false)
	for _, address := range []string{"198.51.100.10", "198.51.100.20", "2001:db8:2::10", "2001:db8:2::20", "203.0.113.2", "2001:db8:3::2"} {
		probe(address, true)
	}
	probe("198.51.100.30", false)
	probe("2001:db8:2::30", false)
	// Update the scope using the exact signed native predecessor and a new
	// frozen base. Internet .20 is now outside the managed set and remains
	// subject to the native rules, while .2 remains blocked.
	digest, _ := binding.Digest()
	previous = &domain.RoleBindingVersion{Revision: 1, Digest: digest, Intent: binding}
	receipt = &first
	inputs.Generation = 2
	node["baseDigest"] = first.Installation.ObservedDigest
	inputs.Capabilities = snapshot(domain.SnapshotCapabilities, map[string]any{"schemaVersion": compiler.ScopedBlockCapabilitiesSchema, "nodes": []any{node}})
	copyManagement := *binding.Management
	copyManagement.InternetDestinations = []netip.Prefix{netip.MustParsePrefix("198.51.100.2/32"), netip.MustParsePrefix("2001:db8:2::2/128")}
	binding.Management = &copyManagement
	compile(2)
	second := apply()
	probe("198.51.100.2", false)
	probe("2001:db8:2::2", false)
	probe("198.51.100.20", true)
	digest, _ = binding.Digest()
	previous = &domain.RoleBindingVersion{Revision: 2, Digest: digest, Intent: binding}
	receipt = &second
	inputs.Generation = 3
	inputs.RoleBindingRemovalOnly = true
	node["baseDigest"] = second.Installation.ObservedDigest
	inputs.Capabilities = snapshot(domain.SnapshotCapabilities, map[string]any{"schemaVersion": compiler.ScopedBlockCapabilitiesSchema, "nodes": []any{node}})
	binding = domain.RoleBindingIntent{SchemaVersion: domain.RoleBindingIntentVersion, Subject: subject}
	compile(3)
	assigned.Permit.ExpiresAt = time.Now().UTC().Add(2 * time.Second).Truncate(time.Second).Format(time.RFC3339)
	// Revocation after the durable pending record must leave the old rules
	// untouched. Re-authorizing the same assignment safely resumes it.
	before := chain()
	calls := 0
	changing := func(context.Context) (domain.RoleBindingAssignment, error) {
		calls++
		if calls > 1 {
			return domain.RoleBindingAssignment{}, domain.ErrRoleBindingInstallation
		}
		return assigned, nil
	}
	if _, err := ApplyRoleBinding(ctx, directory, nftPath, lease, "kernel-test-authority", signer, key, changing); !errors.Is(err, domain.ErrRoleBindingInstallation) || !bytes.Equal(before, chain()) {
		t.Fatalf("revocation wrote native rules: %v", err)
	}
	assigned.Permit.NodeFence++
	assigned.Permit.OperationID = "native-binding-pending-renewal"
	clearReceipt := apply()
	if replay := apply(); replay != clearReceipt {
		t.Fatal("clear receipt changed on replay")
	}
	probe("198.51.100.2", true)
	probe("2001:db8:2::2", true)
	probe("198.51.100.30", false)
	probe("2001:db8:2::30", false)
	deadline, _ := time.Parse(time.RFC3339, clearReceipt.Installation.Permit.ExpiresAt)
	if time.Now().Before(deadline) {
		time.Sleep(time.Until(deadline) + time.Millisecond)
	}
	measurement := func(physical linuxnft.BlockLease) domain.SignedRoleBindingObservation {
		t.Helper()
		sample, err := ObserveRoleBinding(ctx, directory, nftPath, physical, clearReceipt, assigned.Artifact, "kernel-test-authority", signer, key)
		if err != nil || sample.Verify("kernel-test-authority", signer) != nil {
			t.Fatalf("read-only signed native observation: %v", err)
		}
		return sample
	}
	if sample := measurement(lease); sample.Observation.State != domain.RoleBindingNativeMatched {
		t.Fatal("expired execution permit prevented known native observation")
	}
	wrongNamespace := lease
	wrongNamespace.Inode++
	if sample := measurement(wrongNamespace); sample.Observation.State != domain.RoleBindingNativeUnknown || sample.Observation.NativeDigest != "" {
		t.Fatal("unverifiable namespace was reported as healthy/conflicted")
	}
	unrelated, err := os.ReadFile(filepath.Join(work, "unrelated-before"))
	if err != nil || !bytes.Equal(unrelated, nft("", "-j", "list", "chain", "inet", "switchyard_test", "unrelated")) {
		t.Fatal("binding installation changed another chain")
	}
	nft("add rule inet switchyard_test tenant_a ip saddr 203.0.113.0/24 drop\n", "-f", "-")
	conflict := chain()
	if sample := measurement(lease); sample.Observation.State != domain.RoleBindingNativeConflicted || sample.Observation.NativeDigest != bindingHash(conflict) || !bytes.Equal(conflict, chain()) {
		t.Fatal("native drift observation changed or concealed the conflicting rules")
	}
	assigned.Permit.NodeFence++
	assigned.Permit.OperationID = "native-conflict-renewal"
	assigned.Permit.ExpiresAt = time.Now().UTC().Add(2 * time.Minute).Truncate(time.Second).Format(time.RFC3339)
	if _, err := ApplyRoleBinding(ctx, directory, nftPath, lease, "kernel-test-authority", signer, key, authorize); !errors.Is(err, ErrBlockState) || !bytes.Equal(conflict, chain()) {
		t.Fatalf("external edit was overwritten: %v", err)
	}
	t.Log("actual dual-stack packets, explicit protected/native deny boundaries, signed exact readback, scope successor, durable pending resume, owned removal and external drift rejection; authority callbacks and interface confirmation are fixtures")
}
