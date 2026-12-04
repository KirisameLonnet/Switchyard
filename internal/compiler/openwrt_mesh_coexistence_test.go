package compiler

import (
	"crypto/ed25519"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func TestOpenWrtMeshCoexistsWithSignedLocalSource(t *testing.T) {
	scope := RouteScope{NodeID: "node-" + strings.Repeat("a", 64), NamespaceID: "root"}
	origin := RouteScope{NodeID: "company", NamespaceID: "root"}
	pin := MeshPathPin{
		SubjectID: "mesh", EgressID: "home", Source: netip.MustParseAddr("192.0.2.42"),
		Destination: netip.MustParseAddr("203.0.113.80"), Terminal: RoutePlatformOpenWrt,
		TerminalProof: strings.Repeat("a", 64), Forward: []RouteScope{origin, scope}, Return: []RouteScope{scope, origin},
		ForwardNative: []meshNativeHop{{}, {Ingress: "wg", Egress: "wan", Gateway: netip.MustParseAddr("198.51.100.1")}},
		ReturnNative:  []meshNativeHop{{Ingress: "wan", Egress: "wg", Prefix: netip.MustParsePrefix("192.0.2.0/24")}, {}},
	}
	policy := func(pin MeshPathPin, ruleID string) domain.Policy {
		return domain.Policy{Default: &domain.Action{Kind: domain.ActionBlock}, Rules: []domain.Rule{{
			ID: ruleID, Order: 1, Action: domain.Action{Kind: domain.ActionRoute, Egress: pin.EgressID},
			Match: domain.Match{Destinations: []netip.Prefix{netip.PrefixFrom(pin.Destination, 32)},
				Protocols: []uint8{6}, DestinationPorts: []domain.PortRange{{First: 80, Last: 80}}},
		}}}
	}
	localPin := pin
	localPin.SubjectID = "independent"
	localPin.Source = netip.MustParseAddr("192.0.2.43")
	local := openWrtTerminalFixture(t, localPin, policy(localPin, "local-rule")).Preparation.Candidate
	local.Program.Routing.NodeID = scope.NodeID

	meshPolicy := policy(pin, "mesh-terminal")
	plan := openWrtTerminalFixture(t, pin, meshPolicy)
	plan.Model.NodeID = scope.NodeID
	plan.Model.Sources = append(slices.Clone(local.Program.Routing.ManagedSources), plan.Model.Sources...)
	plan.Preparation.Candidate.Paths[0].VerifyFW4Forwarding = true
	leases := append(slices.Clone(local.Paths), plan.Preparation.Candidate.Paths...)
	program, err := CompileOpenWrtMeshPolicyProgram("tenant", meshPolicy, plan.Model, &local)
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := BuildOpenWrtMeshPolicyCandidateUsingLeases(program, local.NamespaceDevice, local.NamespaceInode, leases, &local)
	if err != nil || !reflect.DeepEqual(candidate.Paths[0], local.Paths[0]) || !candidate.Paths[1].VerifyFW4Forwarding {
		t.Fatalf("the local and new mesh leases were not preserved separately: %v", err)
	}
	installed, err := RenderOpenWrtPolicy(local.Program)
	if err != nil {
		t.Fatal(err)
	}
	updated, err := RenderOpenWrtPolicy(program)
	if err != nil {
		t.Fatal(err)
	}
	node := domain.NodeRecoveryScope{TenantID: "tenant", NodeID: scope.NodeID, NamespaceID: scope.NamespaceID}
	i := domain.OpenWrtRoutedInstallation{
		SchemaVersion: domain.OpenWrtPolicyReceiptVersion, AuthorityID: "authority", AuthorityGeneration: 1,
		Permit: domain.InitialBlockPermit{TenantID: node.TenantID, NodeID: node.NodeID, NamespaceID: node.NamespaceID,
			Platform: domain.InitialBlockOpenWrtPolicy, ReleaseResourceID: domain.EnrolledPolicyTargetResourceID(node), TargetRevision: 1},
		DefinitionsDigest: policyDigest(installed), ForwardDigest: strings.Repeat("b", 64), ClassifierDigest: strings.Repeat("c", 64),
		ForwardJumpDigest: strings.Repeat("d", 64), ClassifierJumpDigest: strings.Repeat("e", 64), RoutingDigest: strings.Repeat("f", 64),
		ReplyDigest: strings.Repeat("1", 64), ManagementDigest: strings.Repeat("2", 64),
	}
	_, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := domain.SignOpenWrtRoutedInstallation(i, private)
	if err != nil {
		t.Fatal(err)
	}
	plan.MeshLocalActive, plan.MeshLocalNeutral = &local, &proof
	plan.Preparation.Candidate = candidate
	plan.Preparation.CandidateDefinitionsDigest = policyDigest(updated)
	if !validStagedOpenWrtPolicies("tenant", meshPolicy, []MeshPathPin{pin}, []OpenWrtPolicyCapabilities{plan}) {
		t.Fatal("the staged terminal rejected the disjoint local route")
	}
	retiredModel := plan.Model
	retiredModel.Sources, retiredModel.Egresses = local.Program.Routing.ManagedSources, nil
	retired, err := CompileOpenWrtMeshPolicyProgram("tenant", domain.Policy{Default: meshPolicy.Default}, retiredModel, &local)
	if err != nil || !reflect.DeepEqual(retired, local.Program) {
		t.Fatalf("retiring the last mesh source changed an independent route: %v", err)
	}
	overlap := plan.Model
	overlap.Sources[1].Source = local.Program.Routing.ManagedSources[0].Source
	if _, err := CompileOpenWrtMeshPolicyProgram("tenant", meshPolicy, overlap, &local); !errors.Is(err, ErrOpenWrtMeshSourceOccupied) {
		t.Fatalf("a second role could take the same native source: %v", err)
	}
}
