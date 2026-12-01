package compiler

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func egressTargetFixture(t *testing.T, platform string) (domain.EgressTargetIntent, domain.EgressInterfaceFacts, domain.CompilationInputs) {
	t.Helper()
	snapshots := mixedRouteFixtures(t, false, false)
	input := domain.CompilationInputs{TenantID: "tenant", ResourceID: "routing-inputs", Generation: 7}
	for _, snapshot := range snapshots {
		switch snapshot.Kind {
		case domain.SnapshotInventory:
			input.Inventory = snapshot
		case domain.SnapshotCapabilities:
			input.Capabilities = snapshot
		case domain.SnapshotSources:
			input.Sources = snapshot
		}
	}
	rows, err := InventoryEgressCatalog("tenant", MixedRouteReleaseCompiler, snapshots)
	if err != nil {
		t.Fatal(err)
	}
	var selected domain.InventoryEgressCandidate
	for _, row := range rows {
		if row.Platform == platform {
			selected = row
			break
		}
	}
	if selected.EgressID == "" {
		t.Fatal("fixture has no selected platform")
	}
	kind := domain.InventoryLinuxNetlink
	if platform == "opnsense" {
		kind = domain.InventoryOPNsenseConfigd
	}
	ref := domain.InventoryInterfaceReference{Scope: domain.InventoryObservationScope{NodeRecoveryScope: domain.NodeRecoveryScope{TenantID: "tenant", NodeID: selected.NodeID, NamespaceID: selected.NamespaceID}, IngressPointID: "observation"}, Source: domain.InventorySource{Kind: kind, NativeKey: "native"}, InterfaceID: "confirmed-interface"}
	intent := domain.EgressTargetIntent{SchemaVersion: domain.EgressTargetIntentVersion, TenantID: "tenant", EgressID: "出口/" + platform, Alias: "独立别名", Input: domain.EgressInputReference{ResourceID: input.ResourceID, Generation: input.Generation, Digest: objectLibraryDigest(objectLibraryJSON(t, input))}, Interface: ref, ConfirmationRevision: 3,
		Targets: []domain.EgressCandidateReference{{CandidateID: selected.EgressID, LeaseID: selected.LeaseID, Family: selected.Family, SubjectID: selected.SubjectID}}}
	facts := domain.EgressInterfaceFacts{Reference: ref, ConfirmationRevision: 3, NativeName: selected.NativeInterface, NativeConfigurationID: selected.NativeConfigurationID, AddressFamilies: []string{selected.Family}, Link: domain.InventoryLinkDown}
	return intent, facts, input
}

func TestEgressTargetProjectsFrozenLinuxAndPFScopes(t *testing.T) {
	for _, platform := range []string{"linux", "opnsense"} {
		t.Run(platform, func(t *testing.T) {
			intent, facts, input := egressTargetFixture(t, platform)
			candidate := objectLibraryJSON(t, intent)
			resource := domain.EgressTargetResourceID(intent.TenantID, intent.EgressID)
			raw, hash, err := CompileEgressTargetRelease(intent.TenantID, resource, 1, candidate, nil, facts, input)
			if err != nil {
				t.Fatal(err)
			}
			verified, err := VerifyEgressTargetRelease(raw, intent.TenantID, resource, hash)
			if err != nil || !verified.Reference().Valid() || verified.Effect != ConfigurationOnlyEffect || len(verified.Resolved.Endpoints) != 1 {
				t.Fatalf("target configuration: %+v %v", verified, err)
			}
			endpoint := verified.Resolved.Endpoints[0]
			if endpoint.Platform != platform || endpoint.NativeInterface != facts.NativeName || endpoint.Reference != intent.Targets[0] || verified.Resolved.Interface.Link != domain.InventoryLinkDown {
				t.Fatal("lost selected scope or promoted historical link state")
			}
			if platform == "opnsense" && (endpoint.NativeConfigurationID != facts.NativeConfigurationID || endpoint.Reference.SubjectID == "" || endpoint.FrozenAvailability != "unknown") {
				t.Fatal("PF native key, subject or unknown availability changed")
			}
			if bytes.Contains(raw, []byte(`"capabilities"`)) || bytes.Contains(raw, []byte(`"inventory"`)) {
				t.Fatal("unrelated source input data leaked into target artifact")
			}
			clear(input.Capabilities.Content)
			clear(candidate)
			facts.AddressFamilies[0] = "invalid"
			if _, err := VerifyEgressTargetRelease(raw, intent.TenantID, resource, hash); err != nil {
				t.Fatalf("caller mutation changed frozen target: %v", err)
			}
		})
	}
}

func TestEgressTargetRejectsStaleAndBorrowedCandidates(t *testing.T) {
	intent, facts, input := egressTargetFixture(t, "opnsense")
	tests := map[string]func(*domain.EgressTargetIntent, *domain.EgressInterfaceFacts, *domain.CompilationInputs){
		"generation": func(i *domain.EgressTargetIntent, _ *domain.EgressInterfaceFacts, _ *domain.CompilationInputs) {
			i.Input.Generation++
		},
		"digest": func(i *domain.EgressTargetIntent, _ *domain.EgressInterfaceFacts, _ *domain.CompilationInputs) {
			i.Input.Digest = strings.Repeat("a", 64)
		},
		"lease": func(i *domain.EgressTargetIntent, _ *domain.EgressInterfaceFacts, _ *domain.CompilationInputs) {
			i.Targets[0].LeaseID = "another-lease"
		},
		"subject": func(i *domain.EgressTargetIntent, _ *domain.EgressInterfaceFacts, _ *domain.CompilationInputs) {
			i.Targets[0].SubjectID = "another-subject"
		},
		"native key": func(_ *domain.EgressTargetIntent, f *domain.EgressInterfaceFacts, _ *domain.CompilationInputs) {
			f.NativeConfigurationID = "interfaces/another"
		},
		"native name": func(_ *domain.EgressTargetIntent, f *domain.EgressInterfaceFacts, _ *domain.CompilationInputs) {
			f.NativeName = "other0"
		},
		"confirmation": func(_ *domain.EgressTargetIntent, f *domain.EgressInterfaceFacts, _ *domain.CompilationInputs) {
			f.ConfirmationRevision++
		},
		"tenant": func(_ *domain.EgressTargetIntent, _ *domain.EgressInterfaceFacts, s *domain.CompilationInputs) {
			s.TenantID = "another-tenant"
		},
		"family": func(_ *domain.EgressTargetIntent, f *domain.EgressInterfaceFacts, _ *domain.CompilationInputs) {
			f.AddressFamilies = []string{"ipv4"}
		},
	}
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			i, f := intent, facts
			i.Targets = append([]domain.EgressCandidateReference(nil), intent.Targets...)
			f.AddressFamilies = append([]string(nil), facts.AddressFamilies...)
			source := input
			change(&i, &f, &source)
			if result, err := ResolveEgressTarget(i, f, source); err == nil || len(result.Endpoints) != 0 {
				t.Fatal("stale or borrowed candidate was resolved")
			}
		})
	}
}

func TestEgressTargetDefinitionAndArtifactAreStrict(t *testing.T) {
	intent, facts, input := egressTargetFixture(t, "linux")
	candidate := objectLibraryJSON(t, intent)
	for _, bad := range [][]byte{
		bytes.Replace(candidate, []byte(`"alias":"独立别名"`), []byte(`"alias":"one","alias":"two"`), 1),
		bytes.Replace(candidate, []byte(`"confirmationRevision":3`), []byte(`"confirmationRevision":0`), 1),
		bytes.Replace(candidate, []byte(`"input"`), []byte(`"Input"`), 1),
		append(bytes.TrimSuffix(bytes.Clone(candidate), []byte("}")), []byte(`,"nativePlans":[]}`)...),
	} {
		if _, err := ParseEgressTargetIntent(intent.TenantID, bad); err == nil {
			t.Fatal("ambiguous target document accepted")
		}
	}
	intent.Targets = append(intent.Targets, intent.Targets[0])
	if _, err := intent.Canonical(); err == nil {
		t.Fatal("duplicate address family accepted")
	}
	intent.Targets = intent.Targets[:1]
	resource := domain.EgressTargetResourceID(intent.TenantID, intent.EgressID)
	baseline := &EgressTargetBaseline{Revision: 1, Digest: objectLibraryDigest(candidate), Content: candidate}
	intent.Alias = "新别名"
	raw, hash, err := CompileEgressTargetRelease(intent.TenantID, resource, 2, objectLibraryJSON(t, intent), baseline, facts, input)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyEgressTargetRelease(raw, "other-tenant", resource, hash); err == nil {
		t.Fatal("cross-tenant target verified")
	}
	var altered EgressTargetCompilation
	if json.Unmarshal(raw, &altered) != nil {
		t.Fatal("invalid fixture")
	}
	altered.Resolved.Endpoints[0].Reference.LeaseID = "borrowed"
	if _, err := VerifyEgressTargetRelease(objectLibraryJSON(t, altered), intent.TenantID, resource, hash); err == nil {
		t.Fatal("altered target projection passed authorized hash")
	}
	if _, err := VerifyEgressTargetRelease(bytes.Replace(raw, []byte(ConfigurationOnlyEffect), []byte("install-routing"), 1), intent.TenantID, resource, hash); err == nil {
		t.Fatal("configuration acquired execution permission")
	}
}
