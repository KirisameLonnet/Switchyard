//go:build linux

package etcd

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

func TestOpenWrtTargetLeaseFailureProjectsSignedReason(t *testing.T) {
	f := newInventoryAuthorityFixture(t)
	scope := f.scope.NodeRecoveryScope
	const actor, resource = "operator", "openwrt-target-rejected"
	auth, fence := deviceWorkspaceGrants(t, f, actor, []string{resource})
	r := controller.AtomicCommit{TenantID: scope.TenantID, ActorID: actor, ResourceID: resource, AuthorizationFence: fence}
	if _, err := f.store.StartDevicePolicyTargetRegistration(f.ctx, r, scope, "verify-openwrt", auth); err != nil {
		t.Fatal(err)
	}
	challenge, err := f.store.PollDevicePolicyTargetRegistration(f.ctx, scope, resource)
	if err != nil || challenge == nil {
		t.Fatalf("missing target challenge: %v", err)
	}
	code := domain.OpenWrtTargetRouteLease
	summary := domain.OpenWrtTargetFailureSummary(code)
	failure := domain.DevicePolicyTargetResult{Challenge: *challenge, ObservedAt: time.Now().UTC(), FailureCode: code, FailureSummary: summary}
	proof, err := domain.SignDevicePolicyTargetResult(failure, f.signing)
	if err != nil {
		t.Fatal(err)
	}
	tampered := proof
	tampered.Result.FailureSummary += " private raw error"
	if err := f.store.ReportDevicePolicyTargetRegistration(f.ctx, scope, tampered); !errors.Is(err, domain.ErrDevicePolicyTargetProof) {
		t.Fatalf("altered diagnostic accepted: %v", err)
	}
	if err := f.store.ReportDevicePolicyTargetRegistration(f.ctx, scope, proof); err != nil {
		t.Fatal(err)
	}
	view, err := f.store.GetDevicePolicyTargetRegistration(f.ctx, r, scope, challenge.ID, auth)
	if err != nil || view.State != "rejected" || view.FailureCode != code || view.FailureSummary != summary {
		t.Fatalf("wrong signed target diagnosis: %+v %v", view, err)
	}
	if rev, trafficScope, err := f.store.DevicePolicyTarget(f.ctx, r, scope); err != nil || rev != 0 || trafficScope != nil {
		t.Fatalf("a signed rejection registered capabilities: %d %v %v", rev, trafficScope, err)
	}
}

func TestOpenWrtBootstrapRegistersOnlyFirstGeneration(t *testing.T) {
	f := newInventoryAuthorityFixture(t)
	scope := f.scope.NodeRecoveryScope
	const actor, resource = "operator", "openwrt-template"
	auth, fence := deviceWorkspaceGrants(t, f, actor, []string{resource})
	r := controller.AtomicCommit{TenantID: scope.TenantID, ActorID: actor, ResourceID: resource, AuthorizationFence: fence}
	begun, err := f.store.StartDevicePolicyTargetRegistration(f.ctx, r, scope, "verify-openwrt", auth)
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := f.store.PollDevicePolicyTargetRegistration(f.ctx, scope, resource)
	if err != nil || challenge == nil || challenge.ID != begun.ID {
		t.Fatalf("missing exact node challenge: %v", err)
	}
	capabilities := openWrtNeutralPolicyFixture(t, scope)
	data, err := json.Marshal(capabilities)
	if err != nil {
		t.Fatal(err)
	}
	direct, err := compiler.OpenWrtDevicePolicyTargetInputs(*challenge, data)
	if err != nil {
		t.Fatal(err)
	}
	unverified, err := json.Marshal(direct)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.RegisterCompilationInputs(f.ctx, unverified); !errors.Is(err, controller.ErrInvalidRequest) {
		t.Fatalf("ordinary compilation registration bypassed the native challenge: %v", err)
	}
	proof, err := domain.SignDevicePolicyTargetResult(domain.DevicePolicyTargetResult{Challenge: *challenge, ObservedAt: time.Now().UTC(), OpenWrt: data}, f.signing)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := f.store.ReportDevicePolicyTargetRegistration(f.ctx, scope, proof); err != nil {
			t.Fatalf("first registration or exact replay failed: %v", err)
		}
	}
	view, err := f.store.GetDevicePolicyTargetRegistration(f.ctx, r, scope, challenge.ID, auth)
	if err != nil || view.State != "registered" {
		t.Fatalf("generation was not saved: %+v %v", view, err)
	}
	revision, trafficScope, err := f.store.DevicePolicyTarget(f.ctx, r, scope)
	if err != nil || revision != 0 || trafficScope == nil {
		t.Fatalf("registered OpenWrt scope is unavailable or already published: %v", err)
	}
	otherNode := scope
	otherNode.NodeID = "second-router"
	if revision, trafficScope, err := f.store.DevicePolicyTarget(f.ctx, r, otherNode); err != nil || revision != 0 || trafficScope != nil {
		t.Fatalf("another node's owned deployment must be skipped: r%d scope=%v %v", revision, trafficScope, err)
	}
	if _, err := f.store.StartDevicePolicyTargetRegistration(f.ctx, r, scope, "verify-openwrt-again", auth); !errors.Is(err, ErrDevicePolicyTargetOccupied) {
		t.Fatalf("a second registration replaced first generation: %v", err)
	}
	keys := keysFor(f.root, r, 0, "")
	state, err := f.primary.Get(f.ctx, keys.current)
	if err != nil || len(state.Kvs) != 0 {
		t.Fatal("first-generation registration created an intent or Work")
	}
}

func openWrtNeutralPolicyFixture(t *testing.T, scope domain.NodeRecoveryScope) compiler.OpenWrtPolicyCapabilities {
	t.Helper()
	traffic := templateDeviceScope()
	lease := domain.OpenWrtForwardLease{LeaseID: "roles", NetworkInterface: "lan"}
	source := netip.MustParsePrefix("10.64.10.11/32")
	exit := compiler.OpenWrtPolicyEgress{ID: "proxy", LeaseID: "proxy", Interface: "tun0", Gateway: netip.MustParseAddr("172.19.0.2"),
		Mark: 0x10000, Mask: 0xff0000, Table: 10001, LookupPriority: 80, TerminalPriority: 81, MaxPacketBytes: 1380}
	model := compiler.OpenWrtPolicyModel{NodeID: scope.NodeID, NamespaceID: scope.NamespaceID, OwnerTenant: scope.TenantID,
		Distribution: "ImmortalWrt", SystemVersion: "24.10.4", Target: "x86/64", NFTVersion: "1.1.1", Lease: lease, Scope: &traffic,
		ForwardingBaseDigest: strings.Repeat("a", 64), ClassifierBaseDigest: strings.Repeat("b", 64),
		Sources:  []domain.LinuxForwardBlock{{SubjectID: "client", Interface: "eth2", Source: source}},
		Egresses: []compiler.OpenWrtPolicyEgress{exit}}
	program, err := compiler.CompileOpenWrtPolicyProgram(scope.TenantID, domain.Policy{Default: &domain.Action{Kind: domain.ActionBlock}}, model)
	if err != nil {
		t.Fatal(err)
	}
	fragment, err := compiler.RenderOpenWrtPolicy(program)
	if err != nil {
		t.Fatal(err)
	}
	original := []byte("chain swy_roles { comment \"switchyard:roles:registration:" + strings.Repeat("a", 64) + "\"; }\nchain swy_roles_cls {}\n")
	prepared := domain.OpenWrtPolicyPreparation{SchemaVersion: "switchyard.openwrt-policy-preparation.v2", OriginalDefinitions: original,
		PriorForwardDigest: strings.Repeat("c", 64), PriorClassifierDigest: strings.Repeat("d", 64),
		Expected: domain.OpenWrtForwardBlockPrior{L3Device: "eth2", NetworkDigest: strings.Repeat("e", 64), FirewallDigest: strings.Repeat("f", 64),
			DefinitionsDigest: digestBytes(original), JumpDigest: strings.Repeat("1", 64), ActiveChainDigest: model.ForwardingBaseDigest},
		ClassifierJumpDigest: strings.Repeat("2", 64), ClassifierDigest: model.ClassifierBaseDigest, RoutingDigest: strings.Repeat("3", 64),
		CandidateDefinitionsDigest: digestBytes(fragment), CandidateFW4Digest: strings.Repeat("4", 64),
		Candidate: domain.OpenWrtPolicyCandidate{NamespaceDevice: 4, NamespaceInode: 4026531840, Program: program, Paths: []domain.OpenWrtPolicyRouteLease{}}}
	path := domain.OpenWrtPolicyRouteLease{IngressNetwork: "lan", Path: domain.OpenWrtNativeRouteLease{
		Forward: lease, EgressNetwork: "proxy", IPv4: &domain.OpenWrtPathSections{Lookup: "lookup", Terminal: "terminal", Route: "route"},
		Reply: &domain.OpenWrtReplyPrefixes{IPv4: netip.MustParsePrefix("10.64.10.0/24")},
		Native: domain.NativeRouteLease{Device: 4, Inode: 4026531840, Ingress: "eth2", Egress: exit.Interface, Mark: exit.Mark, Mask: exit.Mask,
			Table: exit.Table, LookupPriority: exit.LookupPriority, TerminalPriority: exit.TerminalPriority, Packets: []domain.NativeRoutePacket{
				{Source: source.Addr(), Destination: netip.MustParseAddr("203.0.113.10"), Gateway: exit.Gateway},
			}},
	}}
	capabilities := compiler.OpenWrtPolicyCapabilities{SchemaVersion: compiler.OpenWrtPolicyCapabilitiesSchema, Model: model, Preparation: prepared,
		Bootstrap: &compiler.OpenWrtPolicyBootstrap{MarkSnapshot: strings.Repeat("5", 64), Leases: []compiler.OpenWrtPolicyLeaseWitness{
			{Lease: path, RoutingDigest: strings.Repeat("6", 64), ReplyDigest: strings.Repeat("7", 64)},
		}}}
	return capabilities
}
