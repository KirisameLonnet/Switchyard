package egress

import (
	"encoding/json"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func sourceKind(value v1.InventorySourceKind) domain.InventorySourceKind {
	switch value {
	case v1.InventorySourceKind_INVENTORY_SOURCE_KIND_LINUX_NETLINK:
		return domain.InventoryLinuxNetlink
	case v1.InventorySourceKind_INVENTORY_SOURCE_KIND_OPENWRT_NETIFD:
		return domain.InventoryOpenWrtNetifd
	case v1.InventorySourceKind_INVENTORY_SOURCE_KIND_OPNSENSE_CONFIGD:
		return domain.InventoryOPNsenseConfigd
	}
	return ""
}
func sourceProto(value domain.InventorySourceKind) v1.InventorySourceKind {
	switch value {
	case domain.InventoryLinuxNetlink:
		return v1.InventorySourceKind_INVENTORY_SOURCE_KIND_LINUX_NETLINK
	case domain.InventoryOpenWrtNetifd:
		return v1.InventorySourceKind_INVENTORY_SOURCE_KIND_OPENWRT_NETIFD
	case domain.InventoryOPNsenseConfigd:
		return v1.InventorySourceKind_INVENTORY_SOURCE_KIND_OPNSENSE_CONFIGD
	}
	return v1.InventorySourceKind_INVENTORY_SOURCE_KIND_UNSPECIFIED
}

func configDomain(tenant, egress string, config *v1.EgressTargetConfig) (domain.EgressTargetIntent, []byte, error) {
	var empty domain.EgressTargetIntent
	if config == nil || !knownMessage(config.ProtoReflect()) || config.Input == nil || config.Interface == nil || len(config.Targets) == 0 || len(config.Targets) > 2 {
		return empty, nil, invalid()
	}
	iface := config.Interface
	target := domain.EgressTargetIntent{SchemaVersion: config.SchemaVersion, TenantID: tenant, EgressID: egress, Alias: config.Alias,
		Input:                domain.EgressInputReference{ResourceID: config.Input.ResourceId, Generation: config.Input.Generation, Digest: config.Input.Digest},
		Interface:            domain.InventoryInterfaceReference{Scope: domain.InventoryObservationScope{NodeRecoveryScope: domain.NodeRecoveryScope{TenantID: tenant, NodeID: iface.NodeId, NamespaceID: iface.NamespaceId}, IngressPointID: iface.IngressPointId}, Source: domain.InventorySource{Kind: sourceKind(iface.SourceKind), NativeKey: iface.SourceKey}, InterfaceID: iface.InterfaceId},
		ConfirmationRevision: config.ConfirmationRevision, Targets: []domain.EgressCandidateReference{}}
	for _, selected := range config.Targets {
		if selected == nil {
			return empty, nil, invalid()
		}
		target.Targets = append(target.Targets, domain.EgressCandidateReference{CandidateID: selected.CandidateId, LeaseID: selected.LeaseId, Family: selected.Family, SubjectID: selected.SubjectId})
	}
	target, err := target.Canonical()
	if err != nil {
		return empty, nil, invalid()
	}
	raw, err := json.Marshal(target)
	if err != nil || len(raw) > compiler.MaxEgressTargetIntentBytes {
		return empty, nil, invalid()
	}
	return target, raw, nil
}

func configProto(target domain.EgressTargetIntent) *v1.EgressTargetConfig {
	r := target.Interface
	result := &v1.EgressTargetConfig{SchemaVersion: target.SchemaVersion, Alias: target.Alias, Input: &v1.EgressTargetInput{ResourceId: target.Input.ResourceID, Generation: target.Input.Generation, Digest: target.Input.Digest},
		Interface: &v1.EgressTargetInterface{NodeId: r.Scope.NodeID, NamespaceId: r.Scope.NamespaceID, IngressPointId: r.Scope.IngressPointID, SourceKind: sourceProto(r.Source.Kind), SourceKey: r.Source.NativeKey, InterfaceId: r.InterfaceID}, ConfirmationRevision: target.ConfirmationRevision, Targets: []*v1.EgressTargetCandidate{}}
	for _, selected := range target.Targets {
		result.Targets = append(result.Targets, candidateProto(selected))
	}
	return result
}

func candidateProto(value domain.EgressCandidateReference) *v1.EgressTargetCandidate {
	return &v1.EgressTargetCandidate{CandidateId: value.CandidateID, LeaseId: value.LeaseID, Family: value.Family, SubjectId: value.SubjectID}
}

func projectionProto(value domain.ResolvedEgressTarget) *v1.EgressTargetProjection {
	result := &v1.EgressTargetProjection{NativeInterface: value.Interface.NativeName, NativeConfigurationId: value.Interface.NativeConfigurationID, FrozenLink: string(value.Interface.Link), Endpoints: []*v1.EgressTargetFrozenEndpoint{}}
	for _, endpoint := range value.Endpoints {
		result.Endpoints = append(result.Endpoints, &v1.EgressTargetFrozenEndpoint{Candidate: candidateProto(endpoint.Reference), Platform: endpoint.Platform, Gateway: endpoint.Gateway, FrozenAvailability: endpoint.FrozenAvailability})
	}
	return result
}
