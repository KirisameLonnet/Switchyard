package dnsrulesource

import (
	"context"
	"errors"
	"time"

	kerrors "github.com/go-kratos/kratos/v2/errors"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

type DomainGroupStore interface {
	ListDNSDomainGroups(context.Context, domain.DNSRuleSourceScope, domain.AuthFencePreconditions) ([]domain.DNSDomainGroupSummary, error)
	LookupDNSDomainGroup(context.Context, domain.DNSRuleSourceScope, domain.AuthFencePreconditions, string, *uint64) (domain.DNSDomainGroupRecord, error)
	SaveDNSDomainGroup(context.Context, domain.DNSDomainGroupSave, string, domain.AuthFencePreconditions, time.Time) (domain.DNSDomainGroupRecord, error)
}

func (s *Service) GetDnsDomainGroups(ctx context.Context, in *v1.GetDnsDomainGroupsRequest) (*v1.DnsDomainGroupCatalog, error) {
	if in == nil || len(in.ProtoReflect().GetUnknown()) != 0 || in.GroupId != nil && !compiler.ValidDNSDomainGroupID(in.GetGroupId()) ||
		in.Revision != nil && (in.GroupId == nil || in.GetRevision() == 0) {
		return nil, groupError(compiler.ErrDNSDomainGroupInvalid)
	}
	scope := domain.DNSRuleSourceScope{TenantID: in.TenantId, LibraryID: in.LibraryId}
	_, fence, err := s.authorizeScope(ctx, scope, false)
	if err != nil {
		return nil, err
	}
	store, ok := s.store.(DomainGroupStore)
	if !ok {
		return nil, groupError(controller.ErrServiceNotConfigured)
	}
	if in.GroupId != nil {
		record, err := store.LookupDNSDomainGroup(ctx, scope, fence, in.GetGroupId(), in.Revision)
		if err != nil {
			return nil, groupError(err)
		}
		return &v1.DnsDomainGroupCatalog{Detail: groupView(record)}, nil
	}
	catalog, err := store.ListDNSDomainGroups(ctx, scope, fence)
	if err != nil {
		return nil, groupError(err)
	}
	out := &v1.DnsDomainGroupCatalog{}
	for _, group := range catalog {
		out.Items = append(out.Items, groupSummaryView(group))
	}
	return out, nil
}

func (s *Service) SaveDnsDomainGroup(ctx context.Context, in *v1.SaveDnsDomainGroupRequest) (*v1.DnsDomainGroup, error) {
	if in == nil || len(in.ProtoReflect().GetUnknown()) != 0 || in.ExpectedRevision == nil || in.GroupId != nil && in.GetGroupId() == "" ||
		len(in.Patterns) > compiler.MaxDNSPatternsPerGroup || len(in.Sources) > compiler.MaxIPRuleSources {
		return nil, groupError(compiler.ErrDNSDomainGroupInvalid)
	}
	scope := domain.DNSRuleSourceScope{TenantID: in.TenantId, LibraryID: in.LibraryId}
	save := domain.DNSDomainGroupSave{Scope: scope, OperationID: in.OperationId, GroupID: in.GetGroupId(), ExpectedRevision: in.GetExpectedRevision(), Name: in.Name}
	for _, item := range in.Patterns {
		if item == nil || len(item.ProtoReflect().GetUnknown()) != 0 {
			return nil, groupError(compiler.ErrDNSDomainGroupInvalid)
		}
		pattern := domain.DNSDomainPattern{Kind: domain.DNSDomainMatchKind(item.Kind), Name: item.Name}
		if item.Excluded {
			save.Exclude = append(save.Exclude, pattern)
		} else {
			save.Include = append(save.Include, pattern)
		}
	}
	for _, item := range in.Sources {
		if item == nil || len(item.ProtoReflect().GetUnknown()) != 0 {
			return nil, groupError(compiler.ErrDNSDomainGroupInvalid)
		}
		save.Sources = append(save.Sources, domain.DNSDomainGroupSourceRef{SourceID: item.SourceId, Generation: item.Generation, Digest: item.Sha256})
	}
	actor, fence, err := s.authorizeScope(ctx, scope, true)
	if err != nil {
		return nil, err
	}
	store, ok := s.store.(DomainGroupStore)
	if !ok {
		return nil, groupError(controller.ErrServiceNotConfigured)
	}
	record, err := store.SaveDNSDomainGroup(ctx, save, actor, fence, time.Now().UTC())
	if err != nil {
		return nil, groupError(err)
	}
	return groupView(record), nil
}

func groupView(record domain.DNSDomainGroupRecord) *v1.DnsDomainGroup {
	view := &v1.DnsDomainGroup{Summary: groupSummaryView(record.Summary()), SavedAt: record.SavedAt.Format(time.RFC3339Nano)}
	for _, patterns := range []struct {
		values  []domain.DNSDomainPattern
		exclude bool
	}{{record.ManualInclude, false}, {record.ManualExclude, true}} {
		for _, pattern := range patterns.values {
			view.Patterns = append(view.Patterns, &v1.DnsRuleSourcePattern{Kind: string(pattern.Kind), Name: pattern.Name, Excluded: patterns.exclude})
		}
	}
	for _, source := range record.Sources {
		view.Sources = append(view.Sources, &v1.DnsDomainGroupSourceReference{SourceId: source.SourceID, Generation: source.Generation, Sha256: source.Digest})
	}
	return view
}

func groupSummaryView(summary domain.DNSDomainGroupSummary) *v1.DnsDomainGroupSummary {
	r := summary.Reference
	return &v1.DnsDomainGroupSummary{Name: summary.Name, Included: uint32(summary.Included), Excluded: uint32(summary.Excluded),
		Reference: &v1.DnsDomainGroupReference{TenantId: r.TenantID, LibraryId: r.LibraryID, GroupId: r.GroupID, Revision: r.Revision, Sha256: r.Digest}}
}

func groupError(err error) error {
	switch {
	case errors.Is(err, compiler.ErrDNSDomainGroupInvalid):
		return kerrors.BadRequest("DNS_GROUP_INVALID", "Invalid domain group or rule source reference")
	case errors.Is(err, controller.ErrIntentNotFound):
		return kerrors.NotFound("DNS_GROUP_NOT_FOUND", "Domain group version was not found")
	case errors.Is(err, controller.ErrRevisionConflict), errors.Is(err, controller.ErrPlanConflict):
		return kerrors.Conflict("DNS_GROUP_CHANGED", "The domain group or source selection changed")
	case errors.Is(err, controller.ErrIdempotencyConflict):
		return kerrors.Conflict("DNS_GROUP_OPERATION_REUSED", "The save request differs from the previous request")
	default:
		return sourceError(err)
	}
}
