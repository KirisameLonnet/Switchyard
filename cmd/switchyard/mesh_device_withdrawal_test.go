package main

import (
	"net/netip"
	"strings"
	"testing"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func TestDescribeWithdrawalOfLastDirectMeshDevice(t *testing.T) {
	subject := domain.RoleBindingSubject{TenantID: "tenant", NodeID: "company", IngressPointID: "lan", SubjectID: "device"}
	scope := domain.NodeRecoveryScope{TenantID: subject.TenantID, NodeID: subject.NodeID, NamespaceID: "root"}
	origin := compiler.RouteScope{NodeID: scope.NodeID, NamespaceID: scope.NamespaceID}
	terminal := compiler.RouteScope{NodeID: "dorm", NamespaceID: "root"}
	source := netip.MustParseAddr("192.0.2.12")
	path := compiler.MeshPathPin{
		SubjectID: subject.SubjectID, OriginIngressPointID: subject.IngressPointID, Source: source,
		Forward: []compiler.RouteScope{origin, terminal}, Return: []compiler.RouteScope{terminal, origin},
		Terminal: compiler.RoutePlatformOpenWrt,
		PreparedPFOrigin: domain.InventoryOPNsensePreparedPath{
			PreparationDigest: strings.Repeat("a", 64), RuleUUID: "c48f3fa9-8a33-4d7b-aa4a-07be87966ed6",
			Protocol: 6, DestinationPort: 443, Destination: netip.MustParseAddr("203.0.113.90"),
			NextHop: domain.OPNsenseReturnRoute{SchemaVersion: domain.OPNsenseReturnRouteSchema, Device: "wg0",
				Destination: netip.MustParseAddr("198.51.100.2"), Prefix: netip.MustParsePrefix("198.51.100.0/24")},
			Return: domain.OPNsenseReturnRoute{SchemaVersion: domain.OPNsenseReturnRouteSchema, Device: "igb1",
				Destination: source, Prefix: netip.MustParsePrefix("192.0.2.0/24")},
		},
	}
	withdrawal, ok := describeMeshDeviceWithdrawal([]compiler.MeshPathPin{path}, scope, subject)
	if !ok || withdrawal.remaining != 0 || len(withdrawal.addresses) != 1 || withdrawal.addresses[0] != source ||
		len(withdrawal.terminals[terminal]) != 1 || withdrawal.terminals[terminal][0] != (domain.MeshDeviceSource{SubjectID: subject.SubjectID, Address: source}) {
		t.Fatalf("direct retirement did not preserve the exact source and terminal: %+v", withdrawal)
	}
	path.Return = path.Return[:1]
	if _, ok := describeMeshDeviceWithdrawal([]compiler.MeshPathPin{path}, scope, subject); ok {
		t.Fatal("a path missing its return endpoint admitted withdrawal")
	}
}
