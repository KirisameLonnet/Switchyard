package compiler

import (
	"slices"

	"switchyard/internal/domain"
)

// CompileOpenWrtDevicePolicyProgram applies each device policy to its frozen
// classifiers with the existing scoped native compiler.
func CompileOpenWrtDevicePolicyProgram(deployment DevicePolicyDeployment, model OpenWrtPolicyModel) (domain.OpenWrtPolicyProgram, error) {
	var empty domain.OpenWrtPolicyProgram
	scope := domain.NodeRecoveryScope{TenantID: model.OwnerTenant, NodeID: model.NodeID, NamespaceID: model.NamespaceID}
	if err := deployment.checkNativeModel(scope, model.Scope, domain.InventoryOpenWrtNetifd); err != nil {
		return empty, err
	}
	sources := make([]domain.LinuxForwardBlock, 0, len(deployment.manifest.Roles))
	for _, role := range deployment.manifest.Roles {
		id := domain.RoleBindingResourceID(role.Version.Intent.Subject)
		for _, source := range role.Sources {
			sources = append(sources, domain.LinuxForwardBlock{SubjectID: id, Interface: role.NativeDevice, Source: source})
		}
	}
	if len(model.Sources) != 0 && !sameDevicePolicySources(model.Sources, sources) {
		return empty, devicePolicyAmbiguous("inventory.ingress", "native model sources differ from the frozen deployment")
	}
	model.Sources = sources
	return compileOpenWrtPolicyProgram(scope.TenantID, model, func(source domain.LinuxForwardBlock) domain.Policy {
		return deployment.policies[source.SubjectID]
	})
}

// CompileOPNsenseDevicePolicyProgram applies each device policy to its frozen
// classifiers. OPNsense enforces logical interface keys in addition to the
// observed kernel devices.
func CompileOPNsenseDevicePolicyProgram(deployment DevicePolicyDeployment, model domain.OPNsensePolicyModel) (domain.OPNsensePolicyProgram, error) {
	var empty domain.OPNsensePolicyProgram
	scope := domain.NodeRecoveryScope{TenantID: model.TenantID, NodeID: model.NodeID, NamespaceID: model.NamespaceID}
	if err := deployment.checkNativeModel(scope, &model.Scope, domain.InventoryOPNsenseConfigd); err != nil {
		return empty, err
	}
	sources := make([]domain.OPNsensePolicySource, 0, len(deployment.manifest.Roles))
	deviceByKey := map[string]string{}
	keyByDevice := map[string]string{}
	for _, role := range deployment.manifest.Roles {
		key, device := role.NativeInterfaceKey, role.NativeDevice
		if key == "" || deviceByKey[key] != "" && deviceByKey[key] != device || keyByDevice[device] != "" && keyByDevice[device] != key {
			return empty, devicePolicyAmbiguous("inventory.ingress.interface", "PF interface key and observed device must identify the same unambiguous attachment")
		}
		deviceByKey[key], keyByDevice[device] = device, key
		id := domain.RoleBindingResourceID(role.Version.Intent.Subject)
		for _, source := range role.Sources {
			sources = append(sources, domain.OPNsensePolicySource{SubjectID: id, InterfaceKey: key, Device: device, Source: source})
		}
	}
	if len(model.Sources) != 0 && !sameDevicePolicySources(model.Sources, sources) {
		return empty, devicePolicyAmbiguous("inventory.ingress", "native model sources differ from the frozen deployment")
	}
	model.Sources = sources
	return compileOPNsensePolicyProgram(scope.TenantID, model, func(source domain.OPNsensePolicySource) domain.Policy {
		return deployment.policies[source.SubjectID]
	})
}

func (d DevicePolicyDeployment) checkNativeModel(scope domain.NodeRecoveryScope, destinations *domain.LinuxBlockScope, platform domain.InventorySourceKind) error {
	if d.policies == nil || scope != d.manifest.Scope {
		return domain.ErrRoleBindingFacts
	}
	if len(d.manifest.Roles) == 0 {
		return ErrDevicePolicyRemovalRequired
	}
	if destinations == nil {
		return domain.ErrRoleBindingFacts
	}
	canonical, err := destinations.Canonical()
	if err != nil || !sameDevicePolicyScope(*d.manifest.Destinations, canonical) {
		return domain.ErrRoleBindingFacts
	}
	for _, role := range d.manifest.Roles {
		if role.Version.Intent.Management.Interface.Source.Kind != platform {
			return domain.ErrRoleBindingFacts
		}
	}
	return d.checkSharedEgressVersions()
}

func (d DevicePolicyDeployment) checkSharedEgressVersions() error {
	refs := map[string]domain.EgressTargetReference{}
	for _, role := range d.manifest.Roles {
		for _, ref := range role.EgressTargets {
			if prior, exists := refs[ref.EgressID]; exists && prior != ref {
				return hostRouteUnsupported("binding.egressTargets", "native model cannot distinguish multiple versions of the same egress")
			}
			refs[ref.EgressID] = ref
		}
	}
	return nil
}

func sameDevicePolicySources[T comparable](actual, expected []T) bool {
	if slices.Equal(actual, expected) {
		return true
	}
	if len(actual) != len(expected) {
		return false
	}
	counts := make(map[T]int, len(expected))
	for _, source := range actual {
		counts[source]++
	}
	for _, source := range expected {
		counts[source]--
		if counts[source] < 0 {
			return false
		}
	}
	return true
}
