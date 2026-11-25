package work

import (
	"context"

	kerrors "github.com/go-kratos/kratos/v2/errors"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/controller"
)

type listQuery interface {
	List(context.Context, controller.ListWorkRequest) (controller.WorkPage, error)
}

func (s *Service) list(ctx context.Context, in *v1.ListCommitWorkRequest) (*v1.ListCommitWorkResponse, error) {
	if ctx == nil || in == nil || len(in.ProtoReflect().GetUnknown()) != 0 ||
		!validID(in.TenantId) || !validID(in.ResourceId) || in.PageSize > controller.MaxWorkPageSize {
		return nil, invalid()
	}
	actor, err := s.authenticate(ctx)
	if err != nil {
		return nil, err
	}
	query, ok := s.query.(listQuery)
	if !ok || nilValue(query) {
		return nil, unavailable()
	}
	page, err := query.List(ctx, controller.ListWorkRequest{TenantID: in.TenantId, ResourceID: in.ResourceId,
		ActorID: actor, BeforeRevision: in.BeforeRevision, PageSize: in.PageSize})
	if ctx.Err() != nil || err != nil && (page.LatestRevision != 0 || page.NextBeforeRevision != 0 || len(page.Items) != 0) {
		return nil, unavailable()
	}
	if onlyCause(err, controller.ErrForbidden) {
		return nil, kerrors.Forbidden("PERMISSION_DENIED", "Access is denied")
	}
	if onlyCause(err, controller.ErrInvalidRequest) {
		return nil, invalid()
	}
	if err != nil || len(page.Items) > controller.MaxWorkPageSize {
		return nil, unavailable()
	}
	out := &v1.ListCommitWorkResponse{TenantId: in.TenantId, ResourceId: in.ResourceId, NextBeforeRevision: page.NextBeforeRevision}
	for _, row := range page.Items {
		if row.TenantID != in.TenantId || row.ResourceID != in.ResourceId || !validWorkID(row.WorkID) ||
			row.Revision == 0 || row.Artifact != nil || row.Installation != nil {
			return nil, unavailable()
		}
		out.Items = append(out.Items, &v1.CommitWorkSummary{WorkId: row.WorkID, Revision: row.Revision,
			PlanHash: row.PlanHash, ArtifactDigest: row.ArtifactDigest})
	}
	return out, nil
}
