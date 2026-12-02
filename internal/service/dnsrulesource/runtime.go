package dnsrulesource

import (
	"context"
	"time"

	kerrors "github.com/go-kratos/kratos/v2/errors"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

type runtimeAuthorizer interface {
	AuthorizeInventoryObservationRead(context.Context, string, string, string) (controller.CommitAuthorization, error)
}

type runtimeStore interface {
	DomainGroupStore
	runtimeObservationStore
}

type runtimeObservationStore interface {
	LookupAuthorizedInventoryObservation(context.Context, domain.InventoryObservationScope, domain.InventorySource, string, domain.AuthFencePreconditions) (domain.InventoryObservationView, error)
}

func (s *Service) GetDnsRuntime(ctx context.Context, in *v1.GetDnsRuntimeRequest) (*v1.DnsRuntimeDiagnostic, error) {
	if in == nil || len(in.ProtoReflect().GetUnknown()) != 0 || in.ResolverId != nil && !compiler.ValidDNSDomainGroupID(in.GetResolverId()) ||
		in.Name != nil && (in.GetName() == "" || len(in.GetName()) > 1024) {
		return nil, invalidRuntimeRequest()
	}
	reference := domain.DNSGroupVersion{TenantID: in.TenantId, LibraryID: in.LibraryId, GroupID: in.GroupId, Revision: in.Revision, Digest: in.Sha256}
	libraryScope := domain.DNSRuleSourceScope{TenantID: in.TenantId, LibraryID: in.LibraryId}
	scope := domain.InventoryObservationScope{NodeRecoveryScope: domain.NodeRecoveryScope{TenantID: in.TenantId, NodeID: in.NodeId, NamespaceID: in.NamespaceId}, IngressPointID: in.IngressPointId}
	source := domain.InventorySource{Kind: nativeDNSInventorySource(in.SourceKind), NativeKey: in.SourceKey}
	if !compiler.ValidDNSDomainGroupReference(reference) || !scope.Valid() || !source.Valid() {
		return nil, invalidRuntimeRequest()
	}

	actor, libraryFence, err := s.authorizeScope(ctx, libraryScope, false)
	if err != nil {
		return nil, err
	}
	store, supported := s.store.(runtimeStore)
	if !supported {
		return nil, sourceError(controller.ErrServiceNotConfigured)
	}
	nodeFence, err := s.runtimeObservationFence(ctx, actor, scope)
	if err != nil {
		return nil, err
	}
	if nodeFence != libraryFence {
		return nil, sourceError(controller.ErrAuthorizationChanged)
	}

	record, err := store.LookupDNSDomainGroup(ctx, libraryScope, libraryFence, reference.GroupID, &reference.Revision)
	if err != nil {
		return nil, groupError(err)
	}
	if record.Group.Version != reference {
		return nil, groupError(controller.ErrIntentNotFound)
	}
	out := &v1.DnsRuntimeDiagnostic{}
	if in.Name != nil {
		matcher, err := compiler.NewDNSDomainMatcher(record.Group)
		if err != nil {
			return nil, sourceError(controller.ErrOutcomeUnknown)
		}
		out.Name, out.NameMatch, err = matcher.ClassifyName(in.GetName())
		if err != nil {
			return nil, invalidRuntimeRequest()
		}
	}
	view, err := store.LookupAuthorizedInventoryObservation(ctx, scope, source, actor, nodeFence)
	if err != nil {
		return nil, sourceError(err)
	}
	projectDNSRuntime(out, view, reference, in.GetResolverId(), time.Now().UTC())
	return out, nil
}

func projectDNSRuntime(out *v1.DnsRuntimeDiagnostic, inventory domain.InventoryObservationView, reference domain.DNSGroupVersion, resolver string, now time.Time) {
	out.State, out.Reason = string(domain.DNSRuntimeUnavailable), "no-runtime-observation"
	if inventory.LastObservation == nil || inventory.Freshness == domain.InventoryUnknown {
		return
	}
	var matched *domain.DNSRuntimeObservation
	entries := inventory.LastObservation.Observation.Snapshot.DNSRuntime
	for i := range entries {
		entry := &entries[i]
		if resolver != "" && entry.Resolver.ResolverID != resolver {
			continue
		}
		if entry.Group != reference {
			out.Reason = "group-not-reported"
			continue
		}
		if matched != nil {
			out.Reason = "resolver-selection-required"
			return
		}
		matched = entry
	}
	if matched == nil {
		if inventory.Freshness != domain.InventoryFresh {
			out.State, out.Reason = "stale", "observation-expired"
		}
		return
	}

	out.Backend = matched.Backend
	out.ResolverId = matched.Resolver.ResolverID
	out.ObservedAt = matched.ObservedAt.Format(time.RFC3339Nano)
	if !matched.FreshUntil.IsZero() {
		out.FreshUntil = matched.FreshUntil.Format(time.RFC3339Nano)
	}
	if inventory.Freshness != domain.InventoryFresh || matched.State == domain.DNSRuntimeObserved && !now.Before(matched.FreshUntil) {
		out.State, out.Reason = "stale", "observation-expired"
		return
	}
	out.State, out.Reason = string(matched.State), matched.Reason
	for _, set := range matched.Families {
		row := &v1.DnsRuntimeAddressFamily{Family: string(set.Family), Expiry: string(set.Expiry),
			MemberCount: set.MemberCount, SampleTruncated: len(set.Members) < int(set.MemberCount)}
		for _, member := range set.Members {
			sample := &v1.DnsRuntimeMember{Address: member.Address.String()}
			if !member.ExpiresAt.IsZero() {
				sample.ExpiresAt = member.ExpiresAt.Format(time.RFC3339Nano)
			}
			row.Members = append(row.Members, sample)
		}
		out.AddressFamilies = append(out.AddressFamilies, row)
	}
}

func (s *Service) runtimeObservationFence(ctx context.Context, actor string, scope domain.InventoryObservationScope) (domain.AuthFencePreconditions, error) {
	authorize, ok := s.authorize.(runtimeAuthorizer)
	if !ok {
		return domain.AuthFencePreconditions{}, sourceError(controller.ErrServiceNotConfigured)
	}
	grant, err := authorize.AuthorizeInventoryObservationRead(ctx, actor, scope.TenantID, scope.NodeID)
	if err != nil {
		return domain.AuthFencePreconditions{}, sourceError(err)
	}
	fence, err := controller.AuthorizeFenceUse(grant.Fence, grant.Epoch, domain.AuthUseRequest{
		TenantID: scope.TenantID, ResourceID: scope.NodeID, ActorID: actor, Operation: domain.AuthOperationInventoryObservationRead,
	}, grant.Decision)
	if err != nil {
		return domain.AuthFencePreconditions{}, sourceError(err)
	}
	return fence, nil
}

func nativeDNSInventorySource(kind v1.InventorySourceKind) domain.InventorySourceKind {
	switch kind {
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

func invalidRuntimeRequest() error {
	return kerrors.BadRequest("DNS_RUNTIME_INVALID", "Invalid DNS diagnostic selection")
}
