package main

import (
	"net/netip"
	"testing"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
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

func TestMeshWithdrawalKeepsOnlyTheExactRoleUntilWorkConfirms(t *testing.T) {
	subject := domain.RoleBindingSubject{TenantID: "tenant", NodeID: "company", IngressPointID: "wireguard", SubjectID: "device"}
	scope := domain.NodeRecoveryScope{TenantID: subject.TenantID, NodeID: subject.NodeID, NamespaceID: "root"}
	release := etcd.DeviceMeshRelease{WorkID: "current-work", PlanHash: "current-plan",
		WithdrawnRoles: map[compiler.RouteScope][]string{
			{NodeID: scope.NodeID, NamespaceID: scope.NamespaceID}: {domain.RoleBindingResourceID(subject)},
		}}
	if !pendingMeshDeviceWithdrawal(release, scope, subject, nil) {
		t.Fatal("withdrawing role was released before signed confirmation")
	}
	otherIngress := subject
	otherIngress.IngressPointID = "lan"
	otherNamespace := scope
	otherNamespace.NamespaceID = "other"
	if pendingMeshDeviceWithdrawal(release, scope, otherIngress, nil) || pendingMeshDeviceWithdrawal(release, otherNamespace, subject, nil) {
		t.Fatal("withdrawal affected another role or namespace")
	}
	work := &v1.GetCommitWorkResponse{WorkId: "older-work", PlanHash: release.PlanHash, Revision: 2,
		RoutedInstallation: &v1.RoutedInstallationStatus{
			Phase: v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED, DesiredRevision: 2,
		}}
	if !pendingMeshDeviceWithdrawal(release, scope, subject, work) {
		t.Fatal("confirmation of another Work released the role")
	}
	work.WorkId = release.WorkID
	work.RoutedInstallation.Phase = v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_PARTIAL
	if !pendingMeshDeviceWithdrawal(release, scope, subject, work) {
		t.Fatal("partial installation released the role")
	}
	work.RoutedInstallation.Phase = v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED
	if pendingMeshDeviceWithdrawal(release, scope, subject, work) {
		t.Fatal("fully confirmed Work did not release the role")
	}
	release.WithdrawnRoles[compiler.RouteScope{NodeID: scope.NodeID, NamespaceID: scope.NamespaceID}] = []string{subject.SubjectID}
	other := subject
	other.SubjectID = "another-device"
	if !pendingMeshDeviceWithdrawal(release, scope, subject, nil) ||
		pendingMeshDeviceWithdrawal(release, scope, other, nil) ||
		pendingMeshDeviceWithdrawal(release, otherNamespace, subject, nil) ||
		pendingMeshDeviceWithdrawal(release, scope, subject, work) {
		t.Fatal("legacy withdrawal did not follow the reserved subject and its confirmation")
	}
}
