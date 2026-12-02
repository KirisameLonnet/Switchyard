package dnsrulesource

import (
	"context"
	"slices"
	"strings"
	"time"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

func (s *Service) ListDnsResolvers(ctx context.Context, in *v1.ListDnsResolversRequest) (*v1.DnsResolverCatalog, error) {
	if in == nil || len(in.ProtoReflect().GetUnknown()) != 0 {
		return nil, invalidRuntimeRequest()
	}
	scope := domain.InventoryObservationScope{NodeRecoveryScope: domain.NodeRecoveryScope{TenantID: in.TenantId, NodeID: in.NodeId, NamespaceID: in.NamespaceId}, IngressPointID: in.IngressPointId}
	source := domain.InventorySource{Kind: nativeDNSInventorySource(in.SourceKind), NativeKey: in.SourceKey}
	if !scope.Valid() || !source.Valid() {
		return nil, invalidRuntimeRequest()
	}
	actor, err := s.authenticateActor(ctx)
	if err != nil {
		return nil, err
	}
	store, supported := s.store.(runtimeObservationStore)
	if !supported {
		return nil, sourceError(controller.ErrServiceNotConfigured)
	}
	fence, err := s.runtimeObservationFence(ctx, actor, scope)
	if err != nil {
		return nil, err
	}
	view, err := store.LookupAuthorizedInventoryObservation(ctx, scope, source, actor, fence)
	if err != nil {
		return nil, sourceError(err)
	}
	return projectDNSResolvers(view, time.Now().UTC()), nil
}

func projectDNSResolvers(view domain.InventoryObservationView, now time.Time) *v1.DnsResolverCatalog {
	if view.LastObservation == nil || view.Freshness == domain.InventoryUnknown {
		return &v1.DnsResolverCatalog{State: "unavailable", Reason: "no-inventory-observation"}
	}
	entries := view.LastObservation.Observation.Snapshot.DNSRuntime
	latest := make(map[string]domain.DNSRuntimeObservation, len(entries))
	for _, row := range entries {
		if view.Freshness != domain.InventoryFresh || row.State == domain.DNSRuntimeObserved && !now.Before(row.FreshUntil) {
			row.State, row.Reason = "stale", "observation-expired"
		}
		id := row.Resolver.ResolverID
		if previous, found := latest[id]; !found || newerDNSResolverObservation(row, previous) {
			latest[id] = row
		}
	}
	if view.Freshness != domain.InventoryFresh && len(latest) == 0 {
		return &v1.DnsResolverCatalog{State: "stale", Reason: "observation-expired"}
	}
	if len(latest) == 0 {
		return &v1.DnsResolverCatalog{State: "unavailable", Reason: "no-runtime-observation"}
	}
	result := &v1.DnsResolverCatalog{State: "reported"}
	if view.Freshness != domain.InventoryFresh {
		result.State, result.Reason = "stale", "observation-expired"
	}
	for id, row := range latest {
		result.Items = append(result.Items, &v1.DnsResolverSummary{
			ResolverId: id, Backend: row.Backend, State: string(row.State), Reason: row.Reason,
			ObservedAt: row.ObservedAt.Format(time.RFC3339Nano),
		})
	}
	slices.SortFunc(result.Items, func(a, b *v1.DnsResolverSummary) int { return strings.Compare(a.ResolverId, b.ResolverId) })
	return result
}

func newerDNSResolverObservation(row, previous domain.DNSRuntimeObservation) bool {
	// One current native reading establishes that this resolver is reporting.
	// Details and availability for any particular group remain on the scoped
	// diagnostic endpoint and require separate object-library authorization.
	if row.State != previous.State {
		if row.State == domain.DNSRuntimeObserved || previous.State == "stale" {
			return true
		}
		if previous.State == domain.DNSRuntimeObserved || row.State == "stale" {
			return false
		}
	}
	return row.ObservedAt.After(previous.ObservedAt)
}
