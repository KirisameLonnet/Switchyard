package compiler

import (
	"cmp"
	"slices"

	"switchyard/internal/domain"
)

// InventoryEgressCatalog projects registered capability candidates after the
// same schema, ownership and witness validation used by publication. It never
// converts a native name into a discovered UUID or fresh reachability claim.
func InventoryEgressCatalog(tenant, version string, snapshots []domain.Snapshot) ([]domain.InventoryEgressCandidate, error) {
	freeze := freezeCompileInputs
	if version == OpenWrtPolicyReleaseCompiler || version == LinuxDevicePolicyReleaseCompiler ||
		version == LinuxDevicePolicySelectorReleaseCompiler || version == OPNsensePolicyReleaseCompiler {
		// The inventory seed is not a policy deployment candidate. Validate
		// the native capability witnesses without requiring a DNS preflight.
		freeze = freezeCompilationSnapshots
	}
	manifest, byKind, analysis, err := freeze(tenant, version, snapshots)
	if err != nil {
		return nil, err
	}
	backend, err := ReleaseCompilerVersion(byKind[domain.SnapshotCapabilities])
	if err != nil {
		return nil, err
	}
	if (backend == LinuxScopedBlockReleaseCompiler || version == LinuxScopedBlockReleaseCompiler) && version != backend {
		return nil, ErrCompile
	}
	var host hostObservations
	var pf opnsenseObservations
	var openwrt []OpenWrtPolicyCapabilities
	var pfPolicy *domain.OPNsensePolicyPreparation
	var linuxDevice *LinuxDevicePolicyCapabilities
	switch backend {
	case LinuxBlockReleaseCompiler, LinuxScopedBlockReleaseCompiler:
		_, err = compileLinuxBlocks(tenant, manifest, byKind, analysis.Resolved)
	case LinuxDevicePolicyReleaseCompiler, LinuxDevicePolicySelectorReleaseCompiler:
		if version != backend {
			return nil, ErrCompile
		}
		c, readErr := readLinuxDevicePolicyCapabilities(tenant, byKind[domain.SnapshotCapabilities])
		linuxDevice, err = &c, readErr
	case OpenWrtBlockReleaseCompiler:
		_, err = compileOpenWrtBlocks(tenant, manifest, byKind, analysis.Resolved)
	case OpenWrtPolicyReleaseCompiler:
		if version != backend {
			return nil, ErrCompile
		}
		c, readErr := readOpenWrtPolicyObservations(tenant, byKind)
		openwrt, err = []OpenWrtPolicyCapabilities{c}, readErr
	case OpenWrtRoutedReleaseCompiler:
		if version != backend {
			return nil, ErrCompile
		}
		_, err = readOpenWrtRoutedObservations(tenant, byKind)
	case OPNsensePolicyReleaseCompiler:
		if version != backend {
			return nil, ErrCompile
		}
		p, readErr := readOPNsensePolicyObservations(tenant, byKind)
		pfPolicy, err = &p, readErr
	case OPNsenseRouteReleaseCompiler:
		pf, err = readOPNsenseObservations(tenant, byKind)
	case MixedRouteReleaseCompiler:
		if version != backend {
			return nil, ErrCompile
		}
		host, pf, err = readMixedObservations(tenant, byKind)
	case MixedRouteReleaseCompilerV2, MixedRouteReleaseCompilerV3:
		if version != backend {
			return nil, ErrCompile
		}
		host, pf, _, err = readStagedObservations(tenant, version, byKind)
		if err == nil && backend == MixedRouteReleaseCompilerV3 {
			var capabilities mixedMeshCapabilities
			capabilities, err = decodeMixedMeshCapabilities(byKind[domain.SnapshotCapabilities])
			for _, terminal := range capabilities.OpenWrt {
				if !validStagedOpenWrtPolicy(tenant, terminal) {
					return nil, ErrCompile
				}
			}
			openwrt = capabilities.OpenWrt
		}
	default:
		host, err = readHostObservations(tenant, byKind)
	}
	if err != nil {
		return nil, err
	}
	result := []domain.InventoryEgressCandidate{}
	if linuxDevice != nil {
		m := linuxDevice.Model
		for _, e := range m.Egresses {
			gateway := ""
			if e.Gateway.IsValid() {
				gateway = e.Gateway.String()
			}
			result = append(result, domain.InventoryEgressCandidate{EgressID: e.ID, NodeID: m.Scope.NodeID, NamespaceID: m.Scope.NamespaceID,
				Platform: "linux", NativeInterface: e.Interface, Gateway: gateway, Family: string(e.Family), LeaseID: e.LeaseID,
				Availability: "unknown", PolicySelectable: !e.Unavailable})
		}
	}
	if pfPolicy != nil {
		m := pfPolicy.Program.Model
		for _, e := range m.Egresses {
			family := "ipv4"
			if e.Gateway.NextHop.Is6() {
				family = "ipv6"
			}
			result = append(result, domain.InventoryEgressCandidate{EgressID: e.ID, NodeID: m.NodeID, NamespaceID: m.NamespaceID, Platform: "opnsense", NativeInterface: e.Gateway.Device, NativeConfigurationID: "interfaces/" + e.Gateway.InterfaceKey, Gateway: e.Gateway.NextHop.String(), Family: family, LeaseID: m.Lease.ID, Availability: "unknown", PolicySelectable: true})
		}
	}
	for _, terminal := range openwrt {
		for _, e := range terminal.Model.Egresses {
			family := "ipv4"
			if e.FamilyBits() == 128 {
				family = "ipv6"
			}
			gateway := ""
			if e.Gateway.IsValid() {
				gateway = e.Gateway.String()
			}
			result = append(result, domain.InventoryEgressCandidate{EgressID: e.ID, NodeID: terminal.Model.NodeID, NamespaceID: terminal.Model.NamespaceID, Platform: "openwrt", NativeInterface: e.Interface, Gateway: gateway, Family: family, LeaseID: e.LeaseID, Availability: "unknown", PolicySelectable: true})
		}
	}

	for scope, node := range host.leases {
		for _, egress := range node.Egresses {
			family := "ipv4"
			if egress.familyBits() == 128 {
				family = "ipv6"
			}
			gateway := ""
			if egress.Gateway.IsValid() {
				gateway = egress.Gateway.String()
			}
			state := egress.State
			if state == "" {
				state = "unknown"
			}
			result = append(result, domain.InventoryEgressCandidate{EgressID: egress.ID, NodeID: scope.node, NamespaceID: scope.namespace, Platform: "linux",
				NativeInterface: egress.Interface, Gateway: gateway, Family: family, LeaseID: egress.LeaseID, Availability: state,
				PolicySelectable: egress.State == "" || egress.State == hostEgressAvailable})
		}
	}
	// The same PF candidate may be present on several selectors. Preserve its
	// subject scope, but avoid duplicate catalogue rows for identical evidence.
	seen := map[domain.InventoryEgressCandidate]bool{}
	for scope, rules := range pf.rules {
		for _, binding := range rules {
			for _, candidate := range binding.Candidates {
				rule := candidate.Evidence.Rule
				family := "ipv4"
				if rule.Family == "inet6" {
					family = "ipv6"
				}
				row := domain.InventoryEgressCandidate{EgressID: candidate.EgressID, NodeID: scope.node, NamespaceID: scope.namespace, SubjectID: binding.SubjectID, Platform: "opnsense",
					NativeInterface: rule.TargetGateway.Device, NativeConfigurationID: "interfaces/" + rule.TargetGateway.InterfaceKey,
					Gateway: rule.TargetGateway.NextHop.String(), Family: family, LeaseID: rule.Lease, Availability: "unknown", PolicySelectable: true}
				if !seen[row] {
					result = append(result, row)
					seen[row] = true
				}
			}
		}
	}
	slices.SortFunc(result, func(a, b domain.InventoryEgressCandidate) int {
		return cmp.Or(cmp.Compare(a.NodeID, b.NodeID), cmp.Compare(a.NamespaceID, b.NamespaceID), cmp.Compare(a.SubjectID, b.SubjectID), cmp.Compare(a.EgressID, b.EgressID),
			cmp.Compare(a.Family, b.Family), cmp.Compare(a.NativeInterface, b.NativeInterface), cmp.Compare(a.Gateway, b.Gateway), cmp.Compare(a.LeaseID, b.LeaseID))
	})
	return result, nil
}
