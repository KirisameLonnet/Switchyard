package binding

import (
	"encoding/json"
	"net/netip"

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
	default:
		return ""
	}
}

func sourceProto(value domain.InventorySourceKind) v1.InventorySourceKind {
	switch value {
	case domain.InventoryLinuxNetlink:
		return v1.InventorySourceKind_INVENTORY_SOURCE_KIND_LINUX_NETLINK
	case domain.InventoryOpenWrtNetifd:
		return v1.InventorySourceKind_INVENTORY_SOURCE_KIND_OPENWRT_NETIFD
	case domain.InventoryOPNsenseConfigd:
		return v1.InventorySourceKind_INVENTORY_SOURCE_KIND_OPNSENSE_CONFIGD
	default:
		return v1.InventorySourceKind_INVENTORY_SOURCE_KIND_UNSPECIFIED
	}
}

func prefixes(values []string) ([]netip.Prefix, error) {
	if len(values) > domain.MaxRoleBindingPrefixes {
		return nil, invalid()
	}
	result := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		prefix, err := netip.ParsePrefix(value)
		if err != nil || prefix.String() != value {
			return nil, invalid()
		}
		result = append(result, prefix)
	}
	return result, nil
}

func configIntent(subject domain.RoleBindingSubject, config *v1.RoleBindingConfig) (domain.RoleBindingIntent, []byte, error) {
	var empty domain.RoleBindingIntent
	if !subject.Valid() || config == nil || !knownMessage(config.ProtoReflect()) || config.Managed == nil {
		return empty, nil, invalid()
	}
	result := domain.RoleBindingIntent{SchemaVersion: config.SchemaVersion, Subject: subject, Managed: *config.Managed}
	if config.Policy != nil {
		result.Policy = &domain.RoleBindingPolicy{TenantID: subject.TenantID, ResourceID: config.Policy.ResourceId, Revision: config.Policy.Revision, Digest: config.Policy.Digest}
	}
	if m := config.Management; m != nil {
		if m.Interface == nil {
			return empty, nil, invalid()
		}
		visibility := domain.SubjectVisibilityUnknown
		switch m.Visibility {
		case v1.RoleBindingVisibility_ROLE_BINDING_VISIBILITY_AGGREGATE:
			visibility = domain.SubjectAggregate
		case v1.RoleBindingVisibility_ROLE_BINDING_VISIBILITY_INDIVIDUAL:
			visibility = domain.SubjectIndividual
		}
		i, e1 := prefixes(m.InternetDestinations)
		internal, e2 := prefixes(m.InternalDestinations)
		management, e3 := prefixes(m.ManagementDestinations)
		if e1 != nil || e2 != nil || e3 != nil {
			return empty, nil, invalid()
		}
		result.Management = &domain.RoleBindingManagement{Interface: domain.InventoryInterfaceReference{Scope: domain.InventoryObservationScope{NodeRecoveryScope: domain.NodeRecoveryScope{TenantID: subject.TenantID, NodeID: subject.NodeID, NamespaceID: m.Interface.NamespaceId}, IngressPointID: subject.IngressPointID}, Source: domain.InventorySource{Kind: sourceKind(m.Interface.SourceKind), NativeKey: m.Interface.SourceKey}, InterfaceID: m.Interface.InterfaceId}, ConfirmationRevision: m.ConfirmationRevision, Visibility: visibility, InternetDestinations: i, InternalDestinations: internal, ManagementDestinations: management}
	}
	canonical, err := result.Canonical()
	if err != nil {
		return empty, nil, invalid()
	}
	raw, err := json.Marshal(canonical)
	if err != nil || len(raw) > MaxRequestBytes {
		return empty, nil, invalid()
	}
	return canonical, raw, nil
}

func subjectProto(value domain.RoleBindingSubject) *v1.RoleBindingSubject {
	return &v1.RoleBindingSubject{TenantId: value.TenantID, NodeId: value.NodeID, IngressPointId: value.IngressPointID, SubjectId: value.SubjectID}
}

func policyProto(value *domain.RoleBindingPolicy) *v1.RoleBindingPolicy {
	if value == nil {
		return nil
	}
	return &v1.RoleBindingPolicy{ResourceId: value.ResourceID, Revision: value.Revision, Digest: value.Digest}
}

func prefixStrings(values []netip.Prefix) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		result = append(result, value.String())
	}
	return result
}

func managementProto(value *domain.RoleBindingManagement) *v1.RoleBindingManagement {
	if value == nil {
		return nil
	}
	visibility := v1.RoleBindingVisibility_ROLE_BINDING_VISIBILITY_AGGREGATE
	if value.Visibility == domain.SubjectIndividual {
		visibility = v1.RoleBindingVisibility_ROLE_BINDING_VISIBILITY_INDIVIDUAL
	}
	return &v1.RoleBindingManagement{Interface: &v1.RoleBindingInterface{NamespaceId: value.Interface.Scope.NamespaceID, SourceKind: sourceProto(value.Interface.Source.Kind), SourceKey: value.Interface.Source.NativeKey, InterfaceId: value.Interface.InterfaceID}, ConfirmationRevision: value.ConfirmationRevision, Visibility: visibility, InternetDestinations: prefixStrings(value.InternetDestinations), InternalDestinations: prefixStrings(value.InternalDestinations), ManagementDestinations: prefixStrings(value.ManagementDestinations)}
}

func configProto(value domain.RoleBindingIntent) *v1.RoleBindingConfig {
	managed := value.Managed
	return &v1.RoleBindingConfig{SchemaVersion: value.SchemaVersion, Managed: &managed, Policy: policyProto(value.Policy), Management: managementProto(value.Management)}
}

func ParseDevicePolicyBinding(subject domain.RoleBindingSubject, config *v1.RoleBindingConfig) (domain.RoleBindingIntent, error) {
	value, _, err := configIntent(subject, config)
	return value, err
}

func DevicePolicyBindingConfig(value domain.RoleBindingIntent) *v1.RoleBindingConfig {
	return configProto(value)
}

func differenceProto(value domain.RoleBindingChange) *v1.RoleBindingDifference {
	kind := v1.RoleBindingChangeKind_ROLE_BINDING_CHANGE_KIND_UNSPECIFIED
	switch value.Kind {
	case domain.RoleBindingNoChange:
		kind = v1.RoleBindingChangeKind_ROLE_BINDING_CHANGE_KIND_UNCHANGED
	case domain.RoleBindingBind:
		kind = v1.RoleBindingChangeKind_ROLE_BINDING_CHANGE_KIND_BIND
	case domain.RoleBindingRebind:
		kind = v1.RoleBindingChangeKind_ROLE_BINDING_CHANGE_KIND_REBIND
	case domain.RoleBindingUnbind:
		kind = v1.RoleBindingChangeKind_ROLE_BINDING_CHANGE_KIND_UNBIND
	case domain.RoleBindingScopeChange:
		kind = v1.RoleBindingChangeKind_ROLE_BINDING_CHANGE_KIND_MANAGEMENT_SCOPE
	}
	effect := v1.RoleBindingConnectionEffect_ROLE_BINDING_CONNECTION_EFFECT_UNSPECIFIED
	switch value.ExistingConnections {
	case compiler.BindingFilterConnectionEffect:
		effect = v1.RoleBindingConnectionEffect_ROLE_BINDING_CONNECTION_EFFECT_FILTER_EXISTING_AND_NEW
	case compiler.BindingRemovalConnectionEffect:
		effect = v1.RoleBindingConnectionEffect_ROLE_BINDING_CONNECTION_EFFECT_RETURN_TO_NATIVE
	}
	return &v1.RoleBindingDifference{Kind: kind, BeforeDigest: value.BeforeDigest, AfterDigest: value.AfterDigest, BeforePolicy: policyProto(value.BeforePolicy), AfterPolicy: policyProto(value.AfterPolicy), BeforeManagement: managementProto(value.BeforeManagement), AfterManagement: managementProto(value.AfterManagement), RetainsNativeOutsideScope: value.RetainsNativeOutsideScope, RestoresNativeWithinPreviousScope: value.RestoresNativeWithinPreviousScope, ConnectionEffect: effect}
}
