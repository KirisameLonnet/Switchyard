package compiler

import (
	"net/netip"
	"slices"

	"switchyard/internal/domain"
)

// NativeImportCapabilitySet is a read-only projection of existing checked
// publication inputs. It supplies the native gateway identity hidden from
// general browser inventory and the exact WRT classifier device by host.
type NativeImportCapabilitySet struct {
	Egresses        []NativeImportEgress
	OpenWrtHosts    []domain.LinuxForwardBlock
	OpenWrtEgresses []OpenWrtPolicyEgress
}

func ProjectNativeImportCapabilities(scope domain.NodeRecoveryScope, version string, snapshots []domain.Snapshot) (NativeImportCapabilitySet, error) {
	var empty NativeImportCapabilitySet
	rows, err := InventoryEgressCatalog(scope.TenantID, version, snapshots)
	if err != nil {
		return empty, err
	}
	_, snapshotsByKind, _, err := freezeCompileInputs(scope.TenantID, version, snapshots)
	if err != nil {
		return empty, err
	}
	var out NativeImportCapabilitySet
	addPF := func(id string, gateway domain.OPNsenseGateway) {
		out.Egresses = append(out.Egresses, NativeImportEgress{ID: id, InterfaceKey: gateway.InterfaceKey, Device: gateway.Device, GatewayName: gateway.Name, NextHop: gateway.NextHop})
	}
	switch version {
	case OpenWrtPolicyReleaseCompiler:
		proof, err := readOpenWrtPolicyObservations(scope.TenantID, snapshotsByKind)
		if err != nil {
			return empty, err
		}
		if proof.Model.NodeID != scope.NodeID || proof.Model.NamespaceID != scope.NamespaceID {
			return out, nil
		}
		out.OpenWrtHosts = slices.Clone(proof.Model.Sources)
		out.OpenWrtEgresses = slices.Clone(proof.Model.Egresses)
		candidate := proof.Preparation.Candidate
		for i, route := range candidate.Program.Routing.Routes {
			lease := candidate.Paths[i]
			out.Egresses = append(out.Egresses, NativeImportEgress{ID: route.EgressID, InterfaceKey: lease.Path.EgressNetwork, Device: route.Egress, NextHop: route.Gateway})
		}
	case OPNsensePolicyReleaseCompiler:
		proof, err := readOPNsensePolicyObservations(scope.TenantID, snapshotsByKind)
		if err != nil {
			return empty, err
		}
		model := proof.Program.Model
		if model.NodeID == scope.NodeID && model.NamespaceID == scope.NamespaceID {
			for _, egress := range model.Egresses {
				addPF(egress.ID, egress.Gateway)
			}
		}
	case OPNsenseRouteReleaseCompiler, MixedRouteReleaseCompiler, MixedRouteReleaseCompilerV2, MixedRouteReleaseCompilerV3:
		var observations opnsenseObservations
		switch version {
		case OPNsenseRouteReleaseCompiler:
			observations, err = readOPNsenseObservations(scope.TenantID, snapshotsByKind)
		case MixedRouteReleaseCompiler:
			_, observations, err = readMixedObservations(scope.TenantID, snapshotsByKind)
		case MixedRouteReleaseCompilerV2, MixedRouteReleaseCompilerV3:
			_, observations, _, err = readStagedObservations(scope.TenantID, version, snapshotsByKind)
		}
		if err != nil {
			return empty, err
		}
		for key, bindings := range observations.rules {
			if key.node == scope.NodeID && key.namespace == scope.NamespaceID {
				for _, binding := range bindings {
					for _, candidate := range binding.Candidates {
						addPF(candidate.EgressID, candidate.Evidence.Rule.TargetGateway)
					}
				}
			}
		}
	}
	for _, row := range rows {
		if row.NodeID != scope.NodeID || row.NamespaceID != scope.NamespaceID || row.Platform != "linux" {
			continue
		}
		var next netip.Addr
		if row.Gateway != "" {
			var err error
			next, err = netip.ParseAddr(row.Gateway)
			if err != nil {
				return empty, ErrNativeImport
			}
		}
		out.Egresses = append(out.Egresses, NativeImportEgress{ID: row.EgressID, InterfaceKey: row.NativeInterface, Device: row.NativeInterface, NextHop: next})
	}
	return out, nil
}
