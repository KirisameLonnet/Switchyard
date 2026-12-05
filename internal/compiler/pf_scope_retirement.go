package compiler

import (
	"slices"
	"strings"

	"switchyard/internal/domain"
)

// PFScopeRetirementPeers uses the verified public release, never the failed
// private PF projection, to identify the OpenWrt terminal classes depending
// on the retired PF. A shared path is only actionable when the exact source
// and attachment can be located and no independent path shares its class.
func PFScopeRetirementPeers(raw []byte, retired domain.NodeRecoveryScope, hash string) ([]domain.PFScopeRetirementPeer, error) {
	release, err := verifyMixedRouteArtifactV2(raw, retired.TenantID, hash)
	if err != nil || release.SchemaVersion != MixedRoutePlanSchemaV3 || release.IR.MeshRetirement != 0 {
		return nil, ErrInvalidPlan
	}
	pf := RouteScope{NodeID: retired.NodeID, NamespaceID: retired.NamespaceID}
	var peers []domain.PFScopeRetirementPeer
	for _, path := range release.IR.Mesh {
		if !slices.Contains(path.Forward, pf) && !slices.Contains(path.Return, pf) {
			continue
		}
		if len(path.Forward) != 2 || len(path.Return) != 2 || path.Forward[0] != pf ||
			path.Return[0] != path.Forward[1] || path.Return[1] != pf || path.Terminal != RoutePlatformOpenWrt {
			return nil, ErrInvalidPlan
		}
		terminal := path.Forward[1]
		i := slices.IndexFunc(release.OpenWrt, func(plan OpenWrtPolicyCapabilities) bool { return plan.scope() == terminal })
		if i < 0 || len(path.ForwardNative) != 2 {
			return nil, ErrInvalidPlan
		}
		candidate := release.OpenWrt[i].Preparation.Candidate.Program.Routing
		var sources []domain.LinuxForwardBlock
		for _, source := range candidate.ManagedSources {
			if source.SubjectID == path.SubjectID && exactMeshDeviceAddress(source.Source, path.Source) &&
				source.Interface == path.ForwardNative[1].Ingress {
				sources = append(sources, source)
			}
		}
		if len(sources) != 1 {
			return nil, ErrInvalidPlan
		}
		for _, other := range release.IR.Mesh {
			if other.Source == path.Source && slices.Contains(other.Forward, terminal) && !slices.Contains(other.Forward, pf) {
				return nil, ErrInvalidPlan
			}
		}
		scope := domain.NodeRecoveryScope{TenantID: retired.TenantID, NodeID: terminal.NodeID, NamespaceID: terminal.NamespaceID}
		index := slices.IndexFunc(peers, func(peer domain.PFScopeRetirementPeer) bool { return peer.Scope == scope })
		if index < 0 {
			peers = append(peers, domain.PFScopeRetirementPeer{Scope: scope, Sources: sources})
		} else if !slices.Contains(peers[index].Sources, sources[0]) {
			peers[index].Sources = append(peers[index].Sources, sources[0])
		}
	}
	if len(peers) == 0 {
		return nil, ErrInvalidPlan
	}
	for index, peer := range peers {
		scope := RouteScope{NodeID: peer.Scope.NodeID, NamespaceID: peer.Scope.NamespaceID}
		i := slices.IndexFunc(release.OpenWrt, func(plan OpenWrtPolicyCapabilities) bool { return plan.scope() == scope })
		if i < 0 {
			return nil, ErrInvalidPlan
		}
		programs, err := ProjectOpenWrtPFRetirement(release.OpenWrt[i], peer)
		if err != nil {
			return nil, err
		}
		protected, err := RenderOpenWrtPFRetirement(programs.Protection, programs.Sources)
		if err != nil {
			return nil, err
		}
		withdrawn, err := RenderOpenWrtPFRetirement(programs.Withdrawal, programs.Sources)
		if err != nil {
			return nil, err
		}
		peers[index].ProtectionDigest = policyDigest(protected)
		peers[index].WithdrawalDigest = policyDigest(withdrawn)
	}
	slices.SortFunc(peers, func(a, b domain.PFScopeRetirementPeer) int {
		if order := strings.Compare(a.Scope.NodeID, b.Scope.NodeID); order != 0 {
			return order
		}
		return strings.Compare(a.Scope.NamespaceID, b.Scope.NamespaceID)
	})
	return peers, nil
}
