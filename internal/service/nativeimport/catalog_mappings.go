package nativeimport

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

type MappingCatalogStore interface {
	ListInventoryCatalog(context.Context, domain.InventoryCatalogQuery, string, domain.AuthFencePreconditions) (domain.InventoryCatalogView, error)
	LookupNativeImportCapabilities(context.Context, domain.NodeRecoveryScope, string, string, domain.AuthFencePreconditions) (compiler.NativeImportCapabilitySet, error)
}

type MappingCatalogAuthorizer interface {
	AuthorizeInventoryCatalog(context.Context, string, domain.InventoryCatalogQuery) (controller.CommitAuthorization, error)
	ConsoleAccess(context.Context, string, string) (domain.ConsoleAccess, error)
}

type CatalogMappings struct {
	store     MappingCatalogStore
	authorize MappingCatalogAuthorizer
}

func NewCatalogMappings(store MappingCatalogStore, authorize MappingCatalogAuthorizer) *CatalogMappings {
	return &CatalogMappings{store: store, authorize: authorize}
}

func (m *CatalogMappings) ResolveNativeImportMappings(ctx context.Context, actor string, scope domain.NodeRecoveryScope, inputResource string, requested []domain.RoleBindingSubject, egressIDs []string) ([]compiler.NativeImportSubject, []compiler.NativeImportEgress, error) {
	clientsRequest := domain.InventoryCatalogQuery{Kind: domain.InventoryCatalogClients, TenantID: scope.TenantID, NodeID: scope.NodeID, NamespaceID: scope.NamespaceID}
	interfacesRequest := domain.InventoryCatalogQuery{Kind: domain.InventoryCatalogInterfaces, TenantID: scope.TenantID, NodeID: scope.NodeID, NamespaceID: scope.NamespaceID}
	fence, err := m.fence(ctx, actor, clientsRequest)
	if err != nil {
		return nil, nil, err
	}
	required, err := m.fence(ctx, actor, interfacesRequest)
	if err != nil {
		return nil, nil, err
	}
	if required != fence {
		return nil, nil, controller.ErrAuthorizationChanged
	}
	clients, err := m.store.ListInventoryCatalog(ctx, clientsRequest, actor, fence)
	if err != nil {
		return nil, nil, err
	}
	interfaces, err := m.store.ListInventoryCatalog(ctx, interfacesRequest, actor, fence)
	if err != nil {
		return nil, nil, err
	}
	resources, err := m.nativeCapabilityResources(ctx, actor, scope.TenantID, inputResource)
	if err != nil {
		return nil, nil, err
	}
	var selectedSubjects []compiler.NativeImportSubject
	var selectedEgresses []compiler.NativeImportEgress
	for _, resource := range resources {
		capabilities, err := m.nativeCapabilityCandidate(ctx, actor, scope, resource, &fence)
		if errors.Is(err, controller.ErrIntentNotFound) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		egresses, err := selectedImportEgresses(nativeImportObservedEgresses(capabilities, interfaces), egressIDs)
		if err != nil {
			continue
		}
		subjects, err := selectedImportSubjects(scope, clients, interfaces, capabilities.OpenWrtHosts, requested)
		if err != nil {
			continue
		}
		if selectedSubjects != nil && (!slices.Equal(selectedSubjects, subjects) || !slices.Equal(selectedEgresses, egresses)) {
			return nil, nil, errMappingUnavailable
		}
		selectedSubjects, selectedEgresses = subjects, egresses
	}
	if selectedSubjects == nil {
		return nil, nil, errMappingUnavailable
	}
	return selectedSubjects, selectedEgresses, nil
}

func (m *CatalogMappings) NativeImportEgressOptions(ctx context.Context, actor string, scope domain.NodeRecoveryScope) ([]compiler.NativeImportEgress, error) {
	query := domain.InventoryCatalogQuery{Kind: domain.InventoryCatalogInterfaces, TenantID: scope.TenantID, NodeID: scope.NodeID, NamespaceID: scope.NamespaceID}
	fence, err := m.fence(ctx, actor, query)
	if err != nil {
		return nil, err
	}
	interfaces, err := m.store.ListInventoryCatalog(ctx, query, actor, fence)
	if err != nil {
		return nil, err
	}
	resources, err := m.nativeCapabilityResources(ctx, actor, scope.TenantID, "")
	if err != nil {
		return nil, err
	}
	options := map[string]compiler.NativeImportEgress{}
	ambiguous := map[string]bool{}
	for _, resource := range resources {
		capabilities, err := m.nativeCapabilityCandidate(ctx, actor, scope, resource, &fence)
		if errors.Is(err, controller.ErrIntentNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, egress := range nativeImportObservedEgresses(capabilities, interfaces) {
			if prior, exists := options[egress.ID]; exists && prior != egress {
				ambiguous[egress.ID] = true
			}
			options[egress.ID] = egress
		}
	}
	var choices []compiler.NativeImportEgress
	for id, choice := range options {
		if !ambiguous[id] {
			choices = append(choices, choice)
		}
	}
	slices.SortFunc(choices, func(a, b compiler.NativeImportEgress) int { return strings.Compare(a.ID, b.ID) })
	return choices, nil
}

func (m *CatalogMappings) nativeCapabilityResources(ctx context.Context, actor, tenant, explicit string) ([]string, error) {
	if explicit != "" {
		return []string{explicit}, nil
	}
	access, err := m.authorize.ConsoleAccess(ctx, actor, tenant)
	if err != nil {
		return nil, err
	}
	var resources []string
	for _, item := range access.Resources {
		if domain.ValidPolicyPackageScope(tenant, item.ResourceID) && slices.Contains(item.Operations, domain.AuthOperationInventoryEgressList) {
			resources = append(resources, item.ResourceID)
		}
	}
	slices.Sort(resources)
	return resources, nil
}

func (m *CatalogMappings) nativeCapabilityCandidate(ctx context.Context, actor string, scope domain.NodeRecoveryScope, resource string, expected *domain.AuthFencePreconditions) (compiler.NativeImportCapabilitySet, error) {
	request := domain.InventoryCatalogQuery{Kind: domain.InventoryCatalogEgresses, TenantID: scope.TenantID, ResourceID: resource}
	fence, err := m.fence(ctx, actor, request)
	if err != nil {
		return compiler.NativeImportCapabilitySet{}, err
	}
	if expected != nil && fence != *expected {
		return compiler.NativeImportCapabilitySet{}, controller.ErrAuthorizationChanged
	}
	return m.store.LookupNativeImportCapabilities(ctx, scope, resource, actor, fence)
}

func (m *CatalogMappings) fence(ctx context.Context, actor string, q domain.InventoryCatalogQuery) (domain.AuthFencePreconditions, error) {
	auth, err := m.authorize.AuthorizeInventoryCatalog(ctx, actor, q)
	if err != nil {
		return domain.AuthFencePreconditions{}, err
	}
	return controller.AuthorizeFenceUse(auth.Fence, auth.Epoch, domain.AuthUseRequest{
		TenantID: q.TenantID, ResourceID: q.AuthorizationResource(), ActorID: actor, Operation: q.Operation(),
	}, auth.Decision)
}

func selectedImportEgresses(choices []compiler.NativeImportEgress, ids []string) ([]compiler.NativeImportEgress, error) {
	available := map[string]compiler.NativeImportEgress{}
	conflicting := map[string]bool{}
	for _, choice := range choices {
		if prior, found := available[choice.ID]; found && prior != choice {
			conflicting[choice.ID] = true
		}
		available[choice.ID] = choice
	}
	var out []compiler.NativeImportEgress
	seen := map[string]bool{}
	for _, id := range ids {
		choice, found := available[id]
		if !found || conflicting[id] || seen[id] {
			return nil, errUnavailable
		}
		seen[id] = true
		out = append(out, choice)
	}
	return out, nil
}

func nativeImportObservedEgresses(capabilities compiler.NativeImportCapabilitySet, interfaces domain.InventoryCatalogView) []compiler.NativeImportEgress {
	if len(capabilities.OpenWrtEgresses) == 0 {
		return capabilities.Egresses
	}
	choices := slices.Clone(capabilities.Egresses)
	for _, view := range interfaces.Observations {
		if view.Freshness != domain.InventoryFresh || view.LastObservation == nil {
			continue
		}
		o := view.LastObservation.Observation
		if o.Source.Kind != domain.InventoryOpenWrtNetifd {
			continue
		}
		for _, item := range o.Snapshot.Interfaces {
			key, named := strings.CutPrefix(item.NativeConfigID, "network/")
			ref := domain.InventoryInterfaceReference{Scope: o.Scope, Source: o.Source, InterfaceID: item.InterfaceID}
			identity := interfaces.InterfaceIdentities[ref.Digest()]
			if !named || key == "" || identity.State != domain.InventoryIdentityConfirmed ||
				identity.Confirmation == nil || identity.Confirmation.BootID != o.BootID ||
				identity.Confirmation.NativeConfigID != item.NativeConfigID || item.Link != domain.InventoryLinkUp {
				continue
			}
			for _, path := range item.EgressPaths {
				for _, lease := range capabilities.OpenWrtEgresses {
					if path.NativeDevice != lease.Interface || path.Gateway != lease.Gateway.String() || path.RoutingTable != lease.Table {
						continue
					}
					choice := compiler.NativeImportEgress{ID: lease.ID, InterfaceKey: key, Device: lease.Interface, NextHop: lease.Gateway}
					if !slices.Contains(choices, choice) {
						choices = append(choices, choice)
					}
				}
			}
		}
	}
	return choices
}

func selectedImportSubjects(scope domain.NodeRecoveryScope, clients, interfaces domain.InventoryCatalogView, wrtHosts []domain.LinuxForwardBlock, requested []domain.RoleBindingSubject) ([]compiler.NativeImportSubject, error) {
	registrations := map[domain.RoleBindingSubject]*domain.InventoryClientRegistration{}
	for _, entry := range clients.Subjects {
		role := domain.RoleBindingSubject{TenantID: entry.TenantID, NodeID: entry.NodeID, IngressPointID: entry.IngressPointID, SubjectID: entry.SubjectID}
		registrations[role] = entry.Discovery
	}
	observations := map[domain.InventoryObservationScope]map[domain.InventorySource]domain.InventoryObservation{}
	for _, row := range clients.Observations {
		if row.Freshness != domain.InventoryFresh || row.LastObservation == nil {
			continue
		}
		o := row.LastObservation.Observation
		if o.Scope.NodeRecoveryScope != scope || o.Snapshot.Clients == nil {
			continue
		}
		if observations[o.Scope] == nil {
			observations[o.Scope] = map[domain.InventorySource]domain.InventoryObservation{}
		}
		observations[o.Scope][o.Source] = o
	}
	var out []compiler.NativeImportSubject
	usedHosts := map[netip.Prefix]bool{}
	for _, role := range requested {
		registration := registrations[role]
		if registration == nil || !registration.Valid() || registration.NamespaceID != scope.NamespaceID {
			return nil, errUnavailable
		}
		observation := observations[domain.InventoryObservationScope{NodeRecoveryScope: scope, IngressPointID: role.IngressPointID}][registration.Source]
		if observation.Snapshot.Clients == nil {
			return nil, errUnavailable
		}
		selected, err := importSubjectsFromObservation(observation, interfaces, registration.CandidateID, wrtHosts)
		if err != nil {
			return nil, err
		}
		for _, host := range selected {
			if usedHosts[host.Source] {
				return nil, errUnavailable
			}
			usedHosts[host.Source] = true
			out = append(out, host)
		}
	}
	return out, nil
}

func importSubjectsFromObservation(o domain.InventoryObservation, interfaces domain.InventoryCatalogView, candidateID string, wrtHosts []domain.LinuxForwardBlock) ([]compiler.NativeImportSubject, error) {
	var selected domain.InventoryClient
	for _, candidate := range o.Snapshot.Clients.Clients {
		if candidate.CandidateID == candidateID {
			selected = candidate
			break
		}
	}
	if selected.CandidateID == "" || selected.Visibility != domain.SubjectIndividual || selected.State == "conflict" {
		return nil, errUnavailable
	}
	ref := domain.InventoryInterfaceReference{Scope: o.Scope, Source: o.Source, InterfaceID: selected.InterfaceID}
	identity := interfaces.InterfaceIdentities[ref.Digest()]
	if identity.State != domain.InventoryIdentityConfirmed || identity.Confirmation == nil || identity.Confirmation.BootID != o.BootID {
		return nil, errUnavailable
	}
	var item domain.InventoryInterface
	for _, candidate := range o.Snapshot.Interfaces {
		if candidate.InterfaceID == selected.InterfaceID {
			item = candidate
			break
		}
	}
	key := item.NativeName
	switch o.Source.Kind {
	case domain.InventoryOpenWrtNetifd:
		key = strings.TrimPrefix(item.NativeConfigID, "network/")
	case domain.InventoryOPNsenseConfigd:
		key = strings.TrimPrefix(item.NativeConfigID, "interfaces/")
	}
	if key == "" || item.NativeName == "" || item.NativeConfigID != identity.Confirmation.NativeConfigID {
		return nil, errUnavailable
	}
	var out []compiler.NativeImportSubject
	for _, raw := range selected.Addresses {
		source, err := netip.ParsePrefix(raw)
		if err != nil || source.Bits() != source.Addr().BitLen() || !source.Addr().IsGlobalUnicast() || source.Addr().Is4In6() {
			return nil, errUnavailable
		}
		device := item.NativeName
		if o.Source.Kind == domain.InventoryOpenWrtNetifd {
			device = ""
			for _, e := range wrtHosts {
				if e.Source == source {
					if device != "" && e.Interface != device {
						return nil, errUnavailable
					}
					device = e.Interface
				}
			}
			if device == "" {
				return nil, errUnavailable
			}
		}
		out = append(out, compiler.NativeImportSubject{Source: source, InterfaceKey: key, Device: device})
	}
	if len(out) == 0 {
		return nil, errUnavailable
	}
	return out, nil
}
