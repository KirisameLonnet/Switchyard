package compiler

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"testing"

	"switchyard/internal/domain"
)

func TestOpenWrtDevicePolicyRemovalBindsPredecessorAndAllowsLaterRebind(t *testing.T) {
	lan := devicePolicyFixture(t, domain.InventoryOpenWrtNetifd, "lan", "eth2", "lan-role", "domestic", testDomesticDevicePolicy)
	deployment, err := ComposeDevicePolicyDeployment(devicePolicyTestNode, []DevicePolicyBinding{lan}, nil)
	if err != nil {
		t.Fatal(err)
	}
	model := openWrtDevicePolicyFixture(deployment.Manifest().Destinations)
	model.Sources = []domain.LinuxForwardBlock{{SubjectID: "lan-old", Interface: "eth2", Source: lan.Sources[0]}}
	prior := checkedWRTDeviceInputs(t, model, domain.Policy{Default: &domain.Action{Kind: domain.ActionRoute, Egress: "direct"}})
	removed := devicePolicyUnbind(t, lan.Version)
	empty, err := ComposeDevicePolicyDeployment(devicePolicyTestNode, []DevicePolicyBinding{lan}, &removed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = BuildDevicePolicyPreparation(empty, prior); err != ErrDevicePolicyRemovalRequired {
		t.Fatal("ordinary empty deployment accepted without explicit predecessor", err)
	}
	change, err := BuildDevicePolicyRemovalPreparation(empty, prior, prior)
	if err != nil {
		t.Fatal(err)
	}
	next := change.OpenWrt
	if len(next.Model.Sources) != 0 || len(next.Model.Egresses) != 0 || len(next.Candidate.Paths) != 0 ||
		next.Model.RemovalOf != OpenWrtPolicyProgramDigest(next.Prior.Candidate.Program) {
		t.Fatal("unbind did not freeze the empty classifier set and its exact predecessor")
	}
	fragment, err := RenderOpenWrtPolicy(next.Candidate.Program)
	if err != nil || !bytes.Equal(fragment, []byte("chain swy_roles_cls {\n}\nchain swy_roles {\n}\n")) {
		t.Fatalf("nonempty removal fragment: %q %v", fragment, err)
	}

	unmarked := next.Model
	unmarked.RemovalOf = ""
	if _, err := CompileOpenWrtPolicyProgram("tenant", domain.Policy{Default: &domain.Action{Kind: domain.ActionBlock}}, unmarked); err == nil {
		t.Fatal("an unmarked empty model reached the native renderer")
	}
	adding := next.Model
	adding.Sources = []domain.LinuxForwardBlock{{SubjectID: "extra", Interface: "eth2", Source: netip.MustParsePrefix("10.64.10.13/32")}}
	if _, err := CompileOpenWrtPolicyProgram("tenant", domain.Policy{Default: &domain.Action{Kind: domain.ActionBlock}}, adding); err == nil {
		t.Fatal("removal marker permitted a new source")
	}

	marshal := func(p domain.OpenWrtPolicyPreparation) []byte {
		raw, _ := json.Marshal(OpenWrtPolicyCapabilities{SchemaVersion: OpenWrtPolicyCapabilitiesSchema, Model: next.Model, Preparation: p})
		return raw
	}
	fresh := next.Prior
	fresh.Candidate = next.Candidate
	fresh.CandidateDefinitionsDigest = policyDigest(fragment)
	if _, err := change.CompilationInputs(prior, marshal(fresh)); err == nil {
		t.Fatal("a native empty-chain preparation bypassed the live predecessor")
	}
	fresh.OriginalDefinitions, err = RenderOpenWrtPolicy(next.Prior.Candidate.Program)
	if err != nil {
		t.Fatal(err)
	}
	fresh.Expected.DefinitionsDigest = next.Prior.CandidateDefinitionsDigest
	cleaned, err := change.CompilationInputs(prior, marshal(fresh))
	if err != nil || !CompilationInputsRequestOpenWrtRemoval(cleaned) {
		t.Fatal("explicit removal did not compile as native input", err)
	}

	rebound := lan
	rebound.Version.Revision = 3
	bindAgain, err := ComposeDevicePolicyDeployment(devicePolicyTestNode, []DevicePolicyBinding{removed}, &rebound)
	if err != nil {
		t.Fatal(err)
	}
	resumed, err := BuildDevicePolicyPreparationFromTemplate(bindAgain, cleaned, prior)
	if err != nil || resumed.OpenWrt.Model.RemovalOf != "" || len(resumed.OpenWrt.Model.Sources) != 1 {
		t.Fatal("retaining the empty lease prevented verified rebinding", err)
	}
}
