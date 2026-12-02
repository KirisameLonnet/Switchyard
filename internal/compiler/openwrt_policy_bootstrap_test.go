package compiler

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"switchyard/internal/domain"
)

func TestOpenWrtPolicyBootstrapValidatesBlankTemplateAndProjectsActualCandidate(t *testing.T) {
	const policy = `{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"route","egress":"proxy"},"addressGroups":[],"rules":[]}`
	client := devicePolicyFixture(t, domain.InventoryOpenWrtNetifd, "lan", "eth2", "new-client", "proxy", policy)
	deployment, err := ComposeDevicePolicyDeployment(devicePolicyTestNode, []DevicePolicyBinding{client}, nil)
	if err != nil {
		t.Fatal(err)
	}
	model := openWrtDevicePolicyFixture(deployment.Manifest().Destinations)
	model.Sources = []domain.LinuxForwardBlock{{SubjectID: "local-host", Interface: "eth2", Source: client.Sources[0]}}
	block := domain.Policy{Default: &domain.Action{Kind: domain.ActionBlock}}
	baseline := checkedWRTDeviceInputs(t, model, block)
	var template OpenWrtPolicyCapabilities
	if json.Unmarshal(baseline.Capabilities.Content, &template) != nil {
		t.Fatal("invalid fixture")
	}
	bootstrap := &OpenWrtPolicyBootstrap{MarkSnapshot: strings.Repeat("5", 64)}
	for _, exit := range model.Egresses {
		lease := domain.OpenWrtPolicyRouteLease{IngressNetwork: "lan", Path: domain.OpenWrtNativeRouteLease{
			Forward: model.Lease, EgressNetwork: exit.ID, IPv4: &domain.OpenWrtPathSections{
				Lookup: "lookup_" + exit.ID, Terminal: "terminal_" + exit.ID, Route: "route_" + exit.ID},
			Reply: &domain.OpenWrtReplyPrefixes{IPv4: netip.PrefixFrom(client.Sources[0].Addr(), 24).Masked()},
			Native: domain.NativeRouteLease{Device: template.Preparation.Candidate.NamespaceDevice, Inode: template.Preparation.Candidate.NamespaceInode,
				Ingress: "eth2", Egress: exit.Interface, Mark: exit.Mark, Mask: exit.Mask, Table: exit.Table, LookupPriority: exit.LookupPriority,
				TerminalPriority: exit.TerminalPriority, Packets: []domain.NativeRoutePacket{{
					Source: client.Sources[0].Addr(), Destination: netip.MustParseAddr("203.0.113.20"), Gateway: exit.Gateway,
				}}}}}
		bootstrap.Leases = append(bootstrap.Leases, OpenWrtPolicyLeaseWitness{Lease: lease, RoutingDigest: strings.Repeat("7", 64), ReplyDigest: strings.Repeat("8", 64)})
	}
	template.Bootstrap = bootstrap
	now := time.Now().UTC()
	challenge := domain.DevicePolicyTargetChallenge{ID: strings.Repeat("a", 64), Scope: devicePolicyTestNode, ResourceID: "resource",
		Authority: domain.IdentityAuthority{ID: "authority", Epoch: "epoch", Generation: 1}, IssuedAt: now,
		ExpiresAt: now.Add(domain.DevicePolicyTargetChallengeLifetime)}
	raw, _ := json.Marshal(template)
	inputs, err := OpenWrtDevicePolicyTargetInputs(challenge, raw)
	if err != nil || inputs.Generation != 1 {
		t.Fatalf("valid blank definitions and native lease evidence were rejected: %v", err)
	}
	next, err := BuildDevicePolicyPreparation(deployment, inputs)
	if err != nil || next.OpenWrt == nil || len(next.OpenWrt.Candidate.Paths) != 1 ||
		next.OpenWrt.Candidate.Paths[0].Path.EgressNetwork != "proxy" || len(next.OpenWrt.Prior.Candidate.Paths) != 0 {
		t.Fatalf("first actual native candidate did not use the verified template directory: %v", err)
	}
	intent := []byte(`{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"block"},"addressGroups":[],"rules":[]}`)
	intentInput := domain.Snapshot{Kind: domain.SnapshotIntent, Content: intent, Version: "bootstrap-intent", Digest: policyDigest(intent)}
	if _, _, err := CompileArtifact("tenant", OpenWrtPolicyReleaseCompiler, []domain.Snapshot{intentInput, inputs.Inventory, inputs.Capabilities, inputs.Sources}); err == nil {
		t.Fatal("a blank deployment template was accepted as an installable Work")
	}
	old := template
	old.Preparation.OriginalDefinitions = []byte("chain swy_roles { drop }\nchain swy_roles_cls {}\n")
	old.Preparation.Expected.DefinitionsDigest = policyDigest(old.Preparation.OriginalDefinitions)
	raw, _ = json.Marshal(old)
	if _, err := OpenWrtDevicePolicyTargetInputs(challenge, raw); !errors.Is(err, domain.ErrDevicePolicyTargetProof) {
		t.Fatalf("previous forwarding rules could be registered as an empty template: %v", err)
	}
	bootstrap.Leases = bootstrap.Leases[:1]
	raw, _ = json.Marshal(template)
	if _, err := OpenWrtDevicePolicyTargetInputs(challenge, raw); !errors.Is(err, domain.ErrDevicePolicyTargetProof) {
		t.Fatalf("an unverified egress was exposed by the template: %v", err)
	}
}
