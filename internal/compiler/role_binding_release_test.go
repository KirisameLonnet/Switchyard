package compiler

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func bindingReleaseFixture(t *testing.T) (domain.CompilationInputs, domain.RoleBindingIntent, domain.Snapshot) {
	t.Helper()
	inputs := aggregateBindingInputs(t)
	facts, err := ReadLinuxAggregateBindingInputs(inputs)
	if err != nil {
		t.Fatal(err)
	}
	policy := scopedBlockSnapshots(t)[0]
	reference := domain.RoleBindingPolicy{TenantID: inputs.TenantID, ResourceID: "policy-package", Revision: 7, Digest: policy.Digest}
	policy.Version = RoleBindingPolicySnapshotVersion(reference)
	binding := domain.RoleBindingIntent{SchemaVersion: domain.RoleBindingIntentVersion, Subject: inputs.RoleBinding.Subject, Managed: true, Policy: &reference, Management: &domain.RoleBindingManagement{Interface: inputs.RoleBinding.Interface, ConfirmationRevision: inputs.RoleBinding.ConfirmationRevision, Visibility: domain.SubjectAggregate,
		InternetDestinations: facts.AllowedScope.InternetDestinations, InternalDestinations: facts.AllowedScope.InternalDestinations, ManagementDestinations: facts.AllowedScope.ManagementDestinations}}
	return inputs, binding, policy
}

func bindingReleaseBytes(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestRoleBindingReleaseBindsVersionScopeAndActualNativeRemoval(t *testing.T) {
	inputs, binding, policy := bindingReleaseFixture(t)
	content := bindingReleaseBytes(t, binding)
	raw, hash, err := CompileRoleBindingRelease(inputs, 1, content, nil, &policy)
	if err != nil {
		t.Fatal(err)
	}
	again, againHash, err := CompileRoleBindingRelease(inputs, 1, content, nil, &policy)
	if err != nil || againHash != hash || !bytes.Equal(again, raw) {
		t.Fatalf("binding compile was not stable: %v", err)
	}
	compiled, err := VerifyRoleBindingRelease(raw, inputs.TenantID, inputs.ResourceID, hash)
	if err != nil || compiled.IR.Policy == nil || compiled.IR.Policy.Version != policy.Version || compiled.Steps[0].Stage != domain.ProtectIngress || len(compiled.NativePlans[0].Program.Drop) != 2 {
		t.Fatalf("binding proof: %+v %v", compiled, err)
	}
	if bytes.Contains(raw, []byte(`"addressGroups"`)) || bytes.Contains(raw, []byte(`"Content"`)) {
		t.Fatal("role artifact copied the separate policy package body")
	}
	if _, err := VerifyLinuxBlockArtifact(raw, inputs.TenantID, "node-a", "namespace-a", hash); err == nil {
		t.Fatal("initial-block verifier accepted a binding release")
	}
	digest, err := binding.Digest()
	if err != nil {
		t.Fatal(err)
	}
	baseline := &domain.RoleBindingVersion{Revision: 1, Digest: digest, Intent: binding}
	updated := binding
	reference := *binding.Policy
	reference.Revision++
	updated.Policy = &reference
	policy.Version = RoleBindingPolicySnapshotVersion(reference)
	_, newHash, err := CompileRoleBindingRelease(inputs, 2, bindingReleaseBytes(t, updated), baseline, &policy)
	if err != nil || newHash == hash {
		t.Fatalf("fixed policy revision did not bind identity: %v", err)
	}
	unbound := domain.RoleBindingIntent{SchemaVersion: domain.RoleBindingIntentVersion, Subject: binding.Subject, Managed: false}
	removal, removalHash, err := CompileRoleBindingRelease(inputs, 2, bindingReleaseBytes(t, unbound), baseline, nil)
	if err != nil {
		t.Fatal(err)
	}
	cleared, err := VerifyRoleBindingRelease(removal, inputs.TenantID, inputs.ResourceID, removalHash)
	if err != nil {
		t.Fatal(err)
	}
	program := cleared.NativePlans[0].Program
	if program.Removal == nil || program.Removal.ResourceID != inputs.ResourceID || len(program.Drop) != 0 || program.Drop == nil || program.Scope != nil || cleared.Steps[0].Stage != domain.UnmanageIngress {
		t.Fatalf("unbind retained policy selectors: %+v", program)
	}
	var batch struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal(cleared.NativePlans[0].NFTBatch, &batch) != nil || len(batch.Nftables) != 1 || batch.Nftables[0]["flush"] == nil {
		t.Fatal("unbind did not render an exclusive chain flush")
	}
	if _, err := VerifyLinuxBlockArtifact(removal, inputs.TenantID, "node-a", "namespace-a", removalHash); err == nil {
		t.Fatal("initial-block verifier accepted removal")
	}
	if _, _, err := CompileRoleBindingRelease(inputs, 1, bindingReleaseBytes(t, unbound), nil, nil); err == nil {
		t.Fatal("unbind fabricated an absent baseline")
	}
	inputs.RoleBindingRemovalOnly = true
	if _, _, err := CompileRoleBindingRelease(inputs, 2, bindingReleaseBytes(t, unbound), baseline, nil); err != nil {
		t.Fatalf("removal-only inputs rejected owned cleanup: %v", err)
	}
	if _, _, err := CompileRoleBindingRelease(inputs, 2, bindingReleaseBytes(t, updated), baseline, &policy); err == nil {
		t.Fatal("removal-only inputs installed a managed binding")
	}
	program.Removal.ResourceID = domain.RoleBindingResourceID(domain.RoleBindingSubject{TenantID: "other", NodeID: "other", IngressPointID: "other", SubjectID: "other"})
	if _, err := RenderLinuxBlockNFT(program); err == nil {
		t.Fatal("removal escaped its dedicated lease")
	}
}

func TestRoleBindingReleaseRejectsUnprovenPolicyAndScope(t *testing.T) {
	for _, mutate := range []func(*domain.CompilationInputs, *domain.RoleBindingIntent, *domain.Snapshot){
		func(_ *domain.CompilationInputs, b *domain.RoleBindingIntent, _ *domain.Snapshot) {
			b.Management.Visibility = domain.SubjectIndividual
		},
		func(_ *domain.CompilationInputs, b *domain.RoleBindingIntent, _ *domain.Snapshot) {
			b.Management.ConfirmationRevision++
		},
		func(_ *domain.CompilationInputs, b *domain.RoleBindingIntent, _ *domain.Snapshot) {
			b.Management.InternalDestinations = []netip.Prefix{}
		},
		func(_ *domain.CompilationInputs, _ *domain.RoleBindingIntent, p *domain.Snapshot) {
			p.Version = "newer-template"
		},
		func(_ *domain.CompilationInputs, _ *domain.RoleBindingIntent, p *domain.Snapshot) {
			p.Content = append(p.Content, ' ')
		},
		func(_ *domain.CompilationInputs, b *domain.RoleBindingIntent, p *domain.Snapshot) {
			p.Content = bytes.Replace(p.Content, []byte(`{"kind":"block"}`), []byte(`{"kind":"route","egress":"some-egress"}`), 1)
			p.Digest = bindingBytesDigest(p.Content)
			b.Policy.Digest = p.Digest
		},
		func(i *domain.CompilationInputs, _ *domain.RoleBindingIntent, _ *domain.Snapshot) {
			i.Inventory = snapshot(i.Inventory.Kind, i.Inventory.Version, strings.Replace(string(i.Inventory.Content), `"internetDestinations":["0.0.0.0/0","::/0"]`, `"internetDestinations":["198.51.100.0/24","2001:db8::/64"]`, 1))
		},
	} {
		inputs, binding, policy := bindingReleaseFixture(t)
		mutate(&inputs, &binding, &policy)
		if raw, hash, err := CompileRoleBindingRelease(inputs, 1, bindingReleaseBytes(t, binding), nil, &policy); err == nil || raw != nil || hash != "" {
			t.Fatalf("unproven binding produced a native release: %v", err)
		}
	}
	inputs, binding, policy := bindingReleaseFixture(t)
	inputs.Inventory = snapshot(inputs.Inventory.Kind, inputs.Inventory.Version, strings.Replace(string(inputs.Inventory.Content), `"internetDestinations":["0.0.0.0/0","::/0"]`, `"internetDestinations":["0.0.0.0/1","128.0.0.0/1","::/0"]`, 1))
	if _, _, err := CompileRoleBindingRelease(inputs, 1, bindingReleaseBytes(t, binding), nil, &policy); err != nil {
		t.Fatalf("fully covered adjacent authority prefixes rejected: %v", err)
	}
	raw, hash, err := CompileRoleBindingRelease(inputs, 1, bindingReleaseBytes(t, binding), nil, &policy)
	if err != nil {
		t.Fatal(err)
	}
	var changed RoleBindingCompilation
	if json.Unmarshal(raw, &changed) != nil {
		t.Fatal("decode fixture")
	}
	changed.NativePlans[0].Program.Scope.ManagementDestinations[0] = netip.MustParsePrefix("198.51.100.21/32")
	if _, err := VerifyRoleBindingRelease(bindingReleaseBytes(t, changed), inputs.TenantID, inputs.ResourceID, hash); err == nil {
		t.Fatal("changed native protection retained original plan authorization")
	}
}
