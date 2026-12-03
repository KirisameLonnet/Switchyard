package compiler

import (
	"errors"
	"net/netip"
	"testing"

	"switchyard/internal/domain"
)

func TestExplainStagedPFPolicyUsesRegisteredBindingIdentity(t *testing.T) {
	role := domain.RoleBindingSubject{TenantID: "tenant", NodeID: "company", IngressPointID: "wireguard", SubjectID: "device"}
	scope := RouteScope{NodeID: role.NodeID, NamespaceID: "root"}
	source, destination := netip.MustParseAddr("10.66.20.11"), netip.MustParseAddr("203.0.113.90")
	gateway := netip.MustParseAddr("10.65.0.1")
	binding := domain.RoleBindingResourceID(role)
	program := domain.OPNsensePolicyProgram{Model: domain.OPNsensePolicyModel{TenantID: role.TenantID}, Rules: []domain.OPNsensePolicyRule{{
		UUID: "route-rule", SubjectID: binding, Device: "wg1", Source: netip.PrefixFrom(source, 32),
		Destinations: []netip.Prefix{netip.PrefixFrom(destination, 32)}, Action: domain.ActionRoute,
		Gateway: &domain.OPNsenseGateway{Name: "remote", Device: "wg0", NextHop: gateway},
	}}}
	plan := OPNsenseStagedPlan{Native: OPNsenseNativePlan{NodeID: scope.NodeID, NamespaceID: scope.NamespaceID,
		Policy: &domain.OPNsensePolicyPreparation{Program: program}}}
	pin := MeshPathPin{SubjectID: role.SubjectID, OriginIngressPointID: role.IngressPointID, Forward: []RouteScope{scope},
		EgressID: "home", PreparedPFOrigin: domain.InventoryOPNsensePreparedPath{RuleUUID: "route-rule"}}
	packet := CompiledPacket{SubjectID: binding, Interface: "wg1", Flow: domain.Flow{Source: source, Destination: destination}}
	inputs := domain.SnapshotManifest{}
	got, err := explainStagedPFPolicy(inputs, []MeshPathPin{pin}, plan, packet)
	if err != nil || got.EgressID != "home" || got.Explanation.Disposition != domain.ActionRoute {
		t.Fatalf("registered binding returned %q, %v", got.EgressID, err)
	}
	pin.OriginIngressPointID = "lan"
	if _, err := explainStagedPFPolicy(inputs, []MeshPathPin{pin}, plan, packet); !errors.Is(err, ErrUnverifiedPath) {
		t.Fatalf("a different access point returned %v", err)
	}
}
