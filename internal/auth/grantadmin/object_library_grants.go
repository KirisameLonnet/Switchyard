package grantadmin

import (
	"context"

	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

func (g *PolicyPackageGrants) ResumeObjectLibrary(ctx context.Context, actor string, request domain.ObjectLibraryCreate) (bool, error) {
	if !validMemberIdentifier(actor) || !request.Valid() {
		return false, ErrInvalid
	}
	resource := domain.ObjectLibraryResourceID(request.TenantID, request.LibraryID(actor))
	return g.resumeResource(ctx, actor, request.TenantID, resource, request.RequestDigest(actor), domain.ErrObjectLibraryOperation)
}

func (g *PolicyPackageGrants) PublishObjectLibrary(ctx context.Context, actor string, request domain.ObjectLibraryCreate, auth controller.CommitAuthorization) error {
	if !validMemberIdentifier(actor) || !request.Valid() {
		return ErrInvalid
	}
	resource := domain.ObjectLibraryResourceID(request.TenantID, request.LibraryID(actor))
	return g.publishResource(ctx, actor, request.TenantID, resource, request.RequestDigest(actor), domain.ErrObjectLibraryOperation, auth)
}
