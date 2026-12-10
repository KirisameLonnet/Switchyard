package policypackage

import (
	"context"
	"encoding/json"
	"errors"

	kerrors "github.com/go-kratos/kratos/v2/errors"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/auth/grantadmin"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/inventory"
)

type Store interface {
	controller.CurrentIntentStore
	LookupPolicyPackage(context.Context, controller.AtomicIntentRead) (domain.PolicyPackageRecord, bool, error)
	ReservePolicyPackageDraft(context.Context, string, domain.AuthFencePreconditions, domain.PolicyPackageCreate, []byte) (domain.PolicyPackageRecord, error)
	UpdatePolicyPackageDraft(context.Context, string, domain.AuthFencePreconditions, domain.PolicyPackageUpdate, controller.CurrentIntentRecord) (domain.PolicyPackageRecord, error)
}

type Authorizer interface {
	AuthorizeTenantManage(context.Context, string, string) (controller.CommitAuthorization, error)
	AuthorizeIntentRead(context.Context, string, string, string) (controller.CommitAuthorization, error)
	AuthorizeCommit(context.Context, string, string, string) (controller.CommitAuthorization, error)
}

type Grants interface {
	Resume(context.Context, string, domain.PolicyPackageCreate) (bool, error)
	Publish(context.Context, string, domain.PolicyPackageCreate, controller.CommitAuthorization) error
}

type Service struct {
	v1.UnimplementedPolicyPackageServiceServer
	auth      inventory.Authenticator
	authorize Authorizer
	store     Store
	grants    Grants
}

func New(auth inventory.Authenticator, authorize Authorizer, store Store, grants Grants) (*Service, error) {
	if auth == nil || authorize == nil || store == nil || grants == nil {
		return nil, controller.ErrServiceNotConfigured
	}
	return &Service{auth: auth, authorize: authorize, store: store, grants: grants}, nil
}

func (s *Service) actor(ctx context.Context) (string, error) {
	principal, err := s.auth.Authenticate(ctx)
	if errors.Is(err, inventory.ErrUnauthenticated) || err == nil && principal.ID == "" {
		return "", kerrors.Unauthorized("UNAUTHENTICATED", "Authentication is required")
	}
	if err != nil {
		return "", kerrors.ServiceUnavailable("AUTHENTICATION_UNAVAILABLE", "Authentication is unavailable")
	}
	return principal.ID, nil
}

func packageFence(auth controller.CommitAuthorization, actor, tenant, resource, operation string) (domain.AuthFencePreconditions, error) {
	return controller.AuthorizeFenceUse(auth.Fence, auth.Epoch, domain.AuthUseRequest{
		TenantID: tenant, ResourceID: resource, ActorID: actor, Operation: operation,
	}, auth.Decision)
}

func (s *Service) readScope(ctx context.Context, actor, tenant, resource string) (controller.AtomicIntentRead, error) {
	if !domain.ValidPolicyPackageScope(tenant, resource) {
		return controller.AtomicIntentRead{}, domain.ErrPolicyPackageInvalid
	}
	auth, err := s.authorize.AuthorizeIntentRead(ctx, actor, tenant, resource)
	if err != nil {
		return controller.AtomicIntentRead{}, err
	}
	fence, err := packageFence(auth, actor, tenant, resource, domain.AuthOperationIntentRead)
	return controller.AtomicIntentRead{TenantID: tenant, ResourceID: resource, AuthorizationFence: fence}, err
}

func (s *Service) GetPolicyPackage(ctx context.Context, in *v1.GetPolicyPackageRequest) (*v1.PolicyPackage, error) {
	if in == nil || len(in.ProtoReflect().GetUnknown()) != 0 {
		return nil, packageError(domain.ErrPolicyPackageInvalid)
	}
	actor, err := s.actor(ctx)
	if err != nil {
		return nil, err
	}
	return s.get(ctx, actor, in.TenantId, in.ResourceId)
}

func (s *Service) get(ctx context.Context, actor, tenant, resource string) (*v1.PolicyPackage, error) {
	scope, err := s.readScope(ctx, actor, tenant, resource)
	if err != nil {
		return nil, packageError(err)
	}
	record, found, err := s.store.LookupPolicyPackage(ctx, scope)
	if err != nil {
		return nil, packageError(err)
	}
	if !found {
		return nil, packageError(controller.ErrIntentNotFound)
	}
	if record.Revision == 0 && record.PublishedRevision != 0 {
		published, found, err := s.store.LookupCurrentIntent(ctx, scope)
		if err != nil {
			return nil, packageError(err)
		}
		if !found {
			return nil, packageError(controller.ErrOutcomeUnknown)
		}
		record.PublishedRevision, record.Draft, record.DraftDigest = published.Revision, published.Content, published.Digest
	}
	return packageView(record), nil
}

func (s *Service) CreatePolicyPackage(ctx context.Context, in *v1.CreatePolicyPackageRequest) (*v1.PolicyPackage, error) {
	if in == nil || len(in.ProtoReflect().GetUnknown()) != 0 {
		return nil, packageError(domain.ErrPolicyPackageInvalid)
	}
	create := domain.PolicyPackageCreate{TenantID: in.TenantId, OperationID: in.OperationId, Name: in.Name,
		SourceResourceID: in.GetSourceResourceId(), SourceRevision: in.GetSourceRevision(), SourceDigest: in.GetSourceSha256(),
		FollowObjectLibrary: in.GetFollowObjectLibrary()}
	providedCopy := in.SourceResourceId != nil || in.SourceRevision != nil || in.SourceSha256 != nil
	if !create.Valid() || providedCopy && (in.SourceResourceId == nil || in.SourceRevision == nil || in.SourceSha256 == nil || create.SourceResourceID == "") {
		return nil, packageError(domain.ErrPolicyPackageInvalid)
	}
	actor, err := s.actor(ctx)
	if err != nil {
		return nil, err
	}
	id := domain.PolicyPackageID(create.TenantID, actor, create.OperationID)
	if replayed, err := s.grants.Resume(ctx, actor, create); err != nil {
		return nil, packageError(err)
	} else if replayed {
		return s.get(ctx, actor, create.TenantID, id)
	}
	auth, err := s.authorize.AuthorizeTenantManage(ctx, actor, create.TenantID)
	if err != nil {
		return nil, packageError(err)
	}
	fence, err := packageFence(auth, actor, create.TenantID, create.TenantID, domain.AuthOperationTenantManage)
	if err != nil {
		return nil, packageError(err)
	}
	if _, err := s.store.ReservePolicyPackageDraft(ctx, actor, fence, create, nil); errors.Is(err, controller.ErrIntentNotFound) {
		candidate, err := s.createDraft(ctx, actor, create)
		if err != nil {
			return nil, err
		}
		if err := s.authorizeDraftDomainGroups(ctx, actor, create.TenantID, candidate, fence); err != nil {
			return nil, packageError(err)
		}
		if _, err := s.store.ReservePolicyPackageDraft(ctx, actor, fence, create, candidate); err != nil {
			return nil, packageError(err)
		}
	} else if err != nil {
		return nil, packageError(err)
	}
	if err := s.grants.Publish(ctx, actor, create, auth); err != nil {
		return nil, packageError(err)
	}
	return s.get(ctx, actor, create.TenantID, id)
}

func (s *Service) createDraft(ctx context.Context, actor string, request domain.PolicyPackageCreate) ([]byte, error) {
	if request.SourceResourceID == "" {
		draft, err := json.Marshal(map[string]any{
			"schemaVersion": "switchyard.intent.v1", "tenantId": request.TenantID,
			"defaultAction": map[string]string{"kind": "block"}, "rules": []any{}, "addressGroups": []any{},
		})
		if err != nil {
			return nil, packageError(err)
		}
		return draft, nil
	}
	source, err := s.get(ctx, actor, request.TenantID, request.SourceResourceID)
	if err != nil {
		return nil, err
	}
	revision := source.Revision
	if revision == 0 {
		revision = source.PublishedRevision
	}
	if revision != request.SourceRevision || source.DraftSha256 != request.SourceDigest {
		return nil, packageError(domain.ErrPolicyPackageRevision)
	}
	return source.DraftJson, nil
}

func (s *Service) UpdatePolicyPackage(ctx context.Context, in *v1.UpdatePolicyPackageRequest) (*v1.PolicyPackage, error) {
	if in == nil || in.ExpectedRevision == nil || len(in.ProtoReflect().GetUnknown()) != 0 || in.Archived != nil && !in.GetArchived() {
		return nil, packageError(domain.ErrPolicyPackageInvalid)
	}
	update := domain.PolicyPackageUpdate{TenantID: in.TenantId, ResourceID: in.ResourceId, ExpectedRevision: in.GetExpectedRevision(),
		ExpectedDigest: in.GetExpectedDraftSha256(), Name: in.Name, Draft: in.DraftJson, Archive: in.GetArchived(),
		FollowObjectLibrary: in.FollowObjectLibrary}
	if !update.Valid() {
		return nil, packageError(domain.ErrPolicyPackageInvalid)
	}
	actor, err := s.actor(ctx)
	if err != nil {
		return nil, err
	}
	scope, err := s.readScope(ctx, actor, update.TenantID, update.ResourceID)
	if err != nil {
		return nil, packageError(err)
	}
	grant, err := s.authorize.AuthorizeCommit(ctx, actor, update.TenantID, update.ResourceID)
	if err != nil {
		return nil, packageError(err)
	}
	fence, err := packageFence(grant, actor, update.TenantID, update.ResourceID, controller.CommitIntentOperation)
	if err != nil {
		return nil, packageError(err)
	}
	if fence != scope.AuthorizationFence {
		return nil, packageError(controller.ErrAuthorizationChanged)
	}
	if update.Draft != nil {
		if err := s.authorizeDraftDomainGroups(ctx, actor, update.TenantID, update.Draft, fence); err != nil {
			return nil, packageError(err)
		}
	}
	var published controller.CurrentIntentRecord
	if update.ExpectedRevision == 0 && !update.Archive {
		record, found, err := s.store.LookupPolicyPackage(ctx, scope)
		if err != nil {
			return nil, packageError(err)
		}
		if !found {
			return nil, packageError(controller.ErrIntentNotFound)
		}
		if record.Revision != 0 {
			return nil, packageError(domain.ErrPolicyPackageRevision)
		}
		if record.PublishedRevision != 0 {
			published, found, err = s.store.LookupCurrentIntent(ctx, scope)
			if err != nil {
				return nil, packageError(err)
			}
			if !found {
				return nil, packageError(controller.ErrOutcomeUnknown)
			}
		}
	}
	out, err := s.store.UpdatePolicyPackageDraft(ctx, actor, fence, update, published)
	if err != nil {
		return nil, packageError(err)
	}
	return packageView(out), nil
}

func packageView(record domain.PolicyPackageRecord) *v1.PolicyPackage {
	return &v1.PolicyPackage{TenantId: record.TenantID, ResourceId: record.ResourceID, Name: record.Name, Revision: record.Revision,
		DraftJson: record.Draft, DraftSha256: record.DraftDigest, Archived: record.Archived, PublishedRevision: record.PublishedRevision,
		FollowObjectLibrary: record.FollowObjectLibrary}
}

func packageError(err error) error {
	switch {
	case errors.Is(err, controller.ErrForbidden):
		return kerrors.Forbidden("FORBIDDEN", "Permission is required for this policy resource")
	case errors.Is(err, domain.ErrPolicyPackageInvalid), errors.Is(err, controller.ErrInvalidRequest), errors.Is(err, grantadmin.ErrInvalid):
		return kerrors.BadRequest("POLICY_PACKAGE_INVALID", "The policy package details are invalid")
	case errors.Is(err, controller.ErrIntentNotFound):
		return kerrors.NotFound("POLICY_PACKAGE_NOT_FOUND", "The policy package was not found")
	case errors.Is(err, domain.ErrPolicyPackageRevision):
		return kerrors.Conflict("POLICY_PACKAGE_REVISION_CHANGED", "The saved policy package changed")
	case errors.Is(err, domain.ErrPolicyPackageDomainGroup):
		return kerrors.Conflict("POLICY_PACKAGE_DOMAIN_GROUP_CHANGED", "Select an existing domain group version")
	case errors.Is(err, domain.ErrEgressRegistrationArchived):
		return kerrors.Conflict("POLICY_PACKAGE_EGRESS_UNAVAILABLE", "选择仍在目录中的稳定出口")
	case errors.Is(err, domain.ErrObjectLibraryArchived):
		return kerrors.Conflict("OBJECT_LIBRARY_ARCHIVED", "The selected object library is archived")
	case errors.Is(err, domain.ErrPolicyPackageArchived):
		return kerrors.Conflict("POLICY_PACKAGE_ARCHIVED", "The policy package is archived")
	case errors.Is(err, domain.ErrPolicyPackageInUse):
		return kerrors.Conflict("POLICY_PACKAGE_IN_USE", "Devices still reference this policy package")
	case errors.Is(err, domain.ErrPolicyPackageDeployed):
		return kerrors.Conflict("POLICY_PACKAGE_DEPLOYED", "This policy package owns a native deployment")
	case errors.Is(err, domain.ErrPolicyPackageOperation):
		return kerrors.Conflict("POLICY_PACKAGE_OPERATION_CHANGED", "This create request was already used with different details")
	case errors.Is(err, controller.ErrAuthorizationChanged), errors.Is(err, grantadmin.ErrConflict):
		return kerrors.Conflict("AUTHORIZATION_CHANGED", "Permissions changed while processing this policy package")
	default:
		return kerrors.ServiceUnavailable("POLICY_PACKAGE_UNAVAILABLE", "The policy package could not be confirmed")
	}
}
