package main

import (
	"net/netip"
	"testing"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func TestPublishedDevicePathsRequireTheExactIngress(t *testing.T) {
	subject := domain.RoleBindingSubject{TenantID: "tenant", NodeID: "company", IngressPointID: "wireguard", SubjectID: "device"}
	scope := domain.NodeRecoveryScope{TenantID: subject.TenantID, NodeID: subject.NodeID, NamespaceID: "root"}
	pin := compiler.MeshPathPin{SubjectID: subject.SubjectID, OriginIngressPointID: subject.IngressPointID,
		Source: netip.MustParseAddr("10.66.20.11"), Destination: netip.MustParseAddr("203.0.113.90"), EgressID: "home",
		Forward: []compiler.RouteScope{{NodeID: "company", NamespaceID: "root"}, {NodeID: "dorm", NamespaceID: "root"}},
		Return:  []compiler.RouteScope{{NodeID: "dorm", NamespaceID: "root"}, {NodeID: "company", NamespaceID: "root"}},
	}
	otherIngress := pin
	otherIngress.OriginIngressPointID = "lan"
	result := projectPublishedDevicePaths([]compiler.MeshPathPin{otherIngress, pin}, scope, subject)
	if paths := result.GetPaths(); len(paths) != 1 || paths[0].EgressId != "home" ||
		len(paths[0].ForwardNodeIds) != 2 || paths[0].ForwardNodeIds[1] != "dorm" ||
		len(paths[0].ReturnNodeIds) != 2 || paths[0].ReturnNodeIds[1] != "company" {
		t.Fatalf("wrong published path: %v", result)
	}
	if paths := projectPublishedDevicePaths([]compiler.MeshPathPin{otherIngress}, scope, subject); paths == nil || len(paths.Paths) != 0 {
		t.Fatalf("another ingress must be excluded: %v", paths)
	}
	pin.OriginIngressPointID = ""
	if paths := projectPublishedDevicePaths([]compiler.MeshPathPin{pin}, scope, subject); paths != nil {
		t.Fatalf("an old release missing ingress identity is unverifiable: %v", paths)
	}
}
