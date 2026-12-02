package main

import (
	"errors"
	"net/http"
	"net/url"
	"time"

	kerrors "github.com/go-kratos/kratos/v2/errors"
	khttp "github.com/go-kratos/kratos/v2/transport/http"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/service/inventory"
)

func attachTopologyLinks(server *khttp.Server, auth inventory.Authenticator, catalogs inventoryCatalogQuery) {
	server.Route("/").GET("/v1/topology-links", func(ctx khttp.Context) error {
		r := ctx.Request()
		ctx.Response().Header().Set("Cache-Control", "no-store")
		query, err := url.ParseQuery(r.URL.RawQuery)
		tenant := query.Get("tenantId")
		scope := domain.InventoryCatalogQuery{TenantID: tenant, Kind: domain.InventoryCatalogNodes}
		if err != nil || !scope.Valid() || len(query) != 1 || len(query["tenantId"]) != 1 || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			return kerrors.BadRequest("INVALID_SCOPE", "A valid tenant scope is required")
		}
		actorID, err := tenantMemberActor(ctx, auth)
		if err != nil {
			return err
		}
		subject := inventory.Principal{ID: actorID}
		nodes, err := catalogs.ReadCatalog(ctx, subject, scope)
		if errors.Is(err, inventory.ErrSubjectForbidden) {
			return kerrors.Forbidden("PERMISSION_DENIED", "The node catalogue is unavailable to this account")
		}
		if err != nil || len(nodes.Nodes) > 32 {
			return topologyUnavailable()
		}

		var input []compiler.WireGuardTopologyNode
		names := make(map[compiler.TopologyEndpoint]string)
		for _, node := range nodes.Nodes {
			view, err := catalogs.ReadCatalog(ctx, subject, domain.InventoryCatalogQuery{TenantID: tenant,
				Kind: domain.InventoryCatalogInterfaces, NodeID: node.NodeID, NamespaceID: node.NamespaceID})
			if errors.Is(err, inventory.ErrSubjectForbidden) {
				continue
			}
			if err != nil {
				return topologyUnavailable()
			}
			if view.ObservationSigner == nil {
				continue
			}
			input = append(input, compiler.WireGuardTopologyNode{Signer: *view.ObservationSigner, Catalog: view})
			for _, stream := range view.Observations {
				if stream.LastObservation == nil || stream.Freshness != domain.InventoryFresh {
					continue
				}
				for _, iface := range stream.LastObservation.Observation.Snapshot.Interfaces {
					names[compiler.TopologyEndpoint{Scope: node, InterfaceID: iface.InterfaceID}] = iface.NativeName
				}
			}
		}
		output := &v1.TopologyLinkCatalog{TenantId: tenant}
		endpoint := func(value compiler.TopologyEndpoint) *v1.TopologyLinkEndpoint {
			return &v1.TopologyLinkEndpoint{NodeId: value.Scope.NodeID, NamespaceId: value.Scope.NamespaceID, InterfaceName: names[value]}
		}
		authority := catalogs.store.IdentityAuthority()
		now := time.Now()
		for _, family := range []domain.PathAddressFamily{domain.PathIPv4, domain.PathIPv6} {
			links, err := compiler.DiscoverWireGuardTopologyLinks(authority.ID, tenant, family, now, input)
			if err != nil {
				return topologyUnavailable()
			}
			for _, link := range links {
				left, right := link.Peers[0], link.Peers[1]
				deadline := left.Evidence.ExpiresAt
				if right.Evidence.ExpiresAt.Before(deadline) {
					deadline = right.Evidence.ExpiresAt
				}
				output.Links = append(output.Links, &v1.ObservedTopologyLink{Id: link.ID, Family: string(link.Family),
					Kind: string(link.Kind), Left: endpoint(left.Local), Right: endpoint(right.Local),
					VerifiedUntil: deadline.UTC().Format(time.RFC3339Nano)})
			}
		}
		return ctx.Result(http.StatusOK, output)
	})
}

func topologyUnavailable() error {
	return kerrors.ServiceUnavailable("TOPOLOGY_UNAVAILABLE", "The verified topology is unavailable")
}
