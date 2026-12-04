package main

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	khttp "github.com/go-kratos/kratos/v2/transport/http"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/inventory"
)

func (s devicePolicyBrowser) egressOptions(ctx khttp.Context) error {
	actor, err := tenantMemberActor(ctx, s.auth)
	if err != nil {
		return err
	}
	r := ctx.Request()
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(r.URL.RawQuery) > 4096 || len(query) != 3 || r.ContentLength != 0 || len(r.TransferEncoding) != 0 ||
		len(query["tenantId"]) != 1 || len(query["nodeId"]) != 1 || len(query["namespaceId"]) != 1 {
		return devicePolicyError(controller.ErrInvalidRequest)
	}
	scope := domain.NodeRecoveryScope{TenantID: query.Get("tenantId"), NodeID: query.Get("nodeId"), NamespaceID: query.Get("namespaceId")}
	if !(domain.InventoryObservationScope{NodeRecoveryScope: scope, IngressPointID: "policy-egresses"}).Valid() {
		return devicePolicyError(controller.ErrInvalidRequest)
	}
	target, selected, err := s.findTarget(ctx, actor, scope, domain.RoleBindingSubject{})
	if err != nil {
		return devicePolicyError(err)
	}
	output := &v1.DevicePolicyEgressCatalog{TenantId: scope.TenantID, NodeId: scope.NodeID}
	ctx.Response().Header().Set("Cache-Control", "no-store")
	if selected != nil {
		catalog, err := (inventoryCatalogQuery{store: s.store, authorizer: s.authz}).ReadCatalog(ctx, inventory.Principal{ID: actor},
			domain.InventoryCatalogQuery{TenantID: scope.TenantID, ResourceID: target.ResourceID, Kind: domain.InventoryCatalogEgresses, EgressTemplate: true})
		if errors.Is(err, inventory.ErrSubjectForbidden) {
			return devicePolicyError(controller.ErrForbidden)
		}
		if err != nil {
			return devicePolicyError(err)
		}
		eligible := map[string]*v1.DevicePolicyEgressOption{}
		for _, path := range catalog.Egresses {
			if path.NodeID != scope.NodeID || path.NamespaceID != scope.NamespaceID || !path.PolicySelectable ||
				path.RegisteredEgressID == "" || path.RegisteredEgressAlias == "" {
				continue
			}
			option := eligible[path.RegisteredEgressID]
			if option == nil {
				option = &v1.DevicePolicyEgressOption{EgressId: path.RegisteredEgressID, Name: path.RegisteredEgressAlias}
				eligible[path.RegisteredEgressID] = option
				output.Egresses = append(output.Egresses, option)
			}
			if !slices.Contains(option.AddressFamilies, path.Family) {
				option.AddressFamilies = append(option.AddressFamilies, path.Family)
				slices.Sort(option.AddressFamilies)
			}
		}
		slices.SortFunc(output.Egresses, func(left, right *v1.DevicePolicyEgressOption) int {
			if order := strings.Compare(left.Name, right.Name); order != 0 {
				return order
			}
			return strings.Compare(left.EgressId, right.EgressId)
		})
	}
	return ctx.Result(http.StatusOK, output)
}
