package grantadmin

import (
	"context"

	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

func (g *PolicyPackageGrants) ResumeEgressRegistration(ctx context.Context, actor string, request domain.CreateEgressRegistration) (bool, error) {
	if !validMemberIdentifier(actor) || !request.Valid() {
		return false, ErrInvalid
	}
	return g.resumeResource(ctx, actor, request.TenantID, request.ResourceID(actor), request.RequestDigest(actor), domain.ErrEgressRegistrationOperation)
}

func (g *PolicyPackageGrants) PublishEgressRegistration(ctx context.Context, actor string, request domain.CreateEgressRegistration, auth controller.CommitAuthorization) error {
	if !validMemberIdentifier(actor) || !request.Valid() {
		return ErrInvalid
	}
	return g.publishResource(ctx, actor, request.TenantID, request.ResourceID(actor), request.RequestDigest(actor), domain.ErrEgressRegistrationOperation, auth)
}
