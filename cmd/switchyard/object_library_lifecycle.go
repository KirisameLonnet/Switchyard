package main

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"time"

	kerrors "github.com/go-kratos/kratos/v2/errors"
	khttp "github.com/go-kratos/kratos/v2/transport/http"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/adapters/postgres"
	"switchyard/internal/auth/authorizer"
	"switchyard/internal/auth/grantadmin"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/browserwrite"
	"switchyard/internal/service/inventory"
)

type objectLibraryLifecycle struct {
	authorizer *authorizer.Authorizer
	store      *etcd.Store
	grants     *grantadmin.PolicyPackageGrants
}

func attachObjectLibraryLifecycle(server *khttp.Server, config serveConfig, auth inventory.Authenticator, authz *authorizer.Authorizer,
	store *etcd.Store, ledger *postgres.GrantLedger, admission identityAdmission) error {
	publisher, err := grantadmin.New(ledger, store, config.Recovery.Epoch)
	if err != nil {
		return err
	}
	grants, err := grantadmin.NewPolicyPackageGrants(ledger, store, authz, publisher)
	if err != nil {
		return err
	}
	service := objectLibraryLifecycle{authorizer: authz, store: store, grants: grants}
	server.Route("/").GET("/v1/object-library/metadata", func(ctx khttp.Context) error {
		actor, err := tenantMemberActor(ctx, auth)
		if err != nil {
			return err
		}
		scope, err := parseObjectLibraryRead(ctx.Request())
		if err != nil {
			return objectLibraryLifecycleError(err)
		}
		khttp.SetOperation(ctx, v1.OperationObjectLibraryLifecycleServiceGetObjectLibraryMetadata)
		out, err := service.get(ctx, actor, scope)
		return objectLibraryLifecycleResult(ctx, out, err)
	})
	server.Route("/").GET("/v1/object-library/references", func(ctx khttp.Context) error {
		actor, err := tenantMemberActor(ctx, auth)
		if err != nil {
			return err
		}
		scope, err := parseObjectLibraryRead(ctx.Request())
		if err != nil {
			return objectLibraryLifecycleError(err)
		}
		khttp.SetOperation(ctx, v1.OperationObjectLibraryLifecycleServiceGetObjectLibraryReferences)
		out, err := service.references(ctx, actor, scope)
		if err != nil {
			return objectLibraryLifecycleError(err)
		}
		return ctx.Result(http.StatusOK, out)
	})
	write := khttp.NewServer(khttp.Timeout(15 * time.Second))
	write.Route("/").POST("/v1/object-libraries", func(ctx khttp.Context) error {
		actor, err := tenantMemberActor(ctx, auth)
		if err != nil {
			return err
		}
		var input v1.CreateObjectLibraryRequest
		if err := bindPolicyPackageHTTP(ctx, &input, 8<<10); err != nil {
			return objectLibraryLifecycleError(domain.ErrObjectLibrary)
		}
		khttp.SetOperation(ctx, v1.OperationObjectLibraryLifecycleServiceCreateObjectLibrary)
		out, err := service.create(ctx, actor, domain.ObjectLibraryCreate{TenantID: input.TenantId, Name: input.Name, OperationID: input.OperationId})
		return objectLibraryLifecycleResult(ctx, out, err)
	})
	write.Route("/").POST("/v1/object-library:rename", func(ctx khttp.Context) error {
		actor, err := tenantMemberActor(ctx, auth)
		if err != nil {
			return err
		}
		var input v1.RenameObjectLibraryRequest
		if err := bindPolicyPackageHTTP(ctx, &input, 8<<10); err != nil || input.ExpectedMetadataRevision == nil {
			return objectLibraryLifecycleError(domain.ErrObjectLibrary)
		}
		khttp.SetOperation(ctx, v1.OperationObjectLibraryLifecycleServiceRenameObjectLibrary)
		out, err := service.rename(ctx, actor, domain.ObjectLibraryRename{
			ObjectLibraryScope: domain.ObjectLibraryScope{TenantID: input.TenantId, LibraryID: input.LibraryId},
			Name:               input.Name, ExpectedRevision: input.GetExpectedMetadataRevision(), OperationID: input.OperationId,
		})
		return objectLibraryLifecycleResult(ctx, out, err)
	})
	write.Route("/").POST("/v1/object-library:archive", func(ctx khttp.Context) error {
		actor, err := tenantMemberActor(ctx, auth)
		if err != nil {
			return err
		}
		var input v1.ArchiveObjectLibraryRequest
		if err := bindPolicyPackageHTTP(ctx, &input, 8<<10); err != nil || input.ExpectedMetadataRevision == nil {
			return objectLibraryLifecycleError(domain.ErrObjectLibrary)
		}
		khttp.SetOperation(ctx, v1.OperationObjectLibraryLifecycleServiceArchiveObjectLibrary)
		request := domain.ObjectLibraryArchive{ObjectLibraryScope: domain.ObjectLibraryScope{TenantID: input.TenantId, LibraryID: input.LibraryId},
			ExpectedRevision: input.GetExpectedMetadataRevision(), OperationID: input.OperationId}
		if !request.Valid() {
			return objectLibraryLifecycleError(domain.ErrObjectLibrary)
		}
		fence, err := service.authorizeUpdate(ctx, actor, request.ObjectLibraryScope)
		if err != nil {
			return objectLibraryLifecycleError(err)
		}
		out, err := store.ArchiveObjectLibrary(ctx, actor, fence, request)
		return objectLibraryLifecycleResult(ctx, out, err)
	})
	create, err := browserwrite.NewRestricted(config.BrowserOrigin, admission.guardAccessChange(write))
	if err != nil {
		return err
	}
	rename, err := browserwrite.NewRestricted(config.BrowserOrigin, write)
	if err != nil {
		return err
	}
	server.Handle("/v1/object-libraries", create)
	server.Handle("/v1/object-library:rename", rename)
	server.Handle("/v1/object-library:archive", rename)
	return nil
}

func parseObjectLibraryRead(r *http.Request) (domain.ObjectLibraryScope, error) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(r.URL.RawQuery) > 2048 || r.ContentLength != 0 || len(query) != 2 || len(query["tenantId"]) != 1 || len(query["libraryId"]) != 1 {
		return domain.ObjectLibraryScope{}, domain.ErrObjectLibrary
	}
	scope := domain.ObjectLibraryScope{TenantID: query.Get("tenantId"), LibraryID: query.Get("libraryId")}
	if !scope.Valid() {
		return domain.ObjectLibraryScope{}, domain.ErrObjectLibrary
	}
	return scope, nil
}

func (s objectLibraryLifecycle) create(ctx context.Context, actor string, request domain.ObjectLibraryCreate) (domain.ObjectLibraryMetadata, error) {
	var empty domain.ObjectLibraryMetadata
	if !request.Valid() {
		return empty, domain.ErrObjectLibrary
	}
	scope := domain.ObjectLibraryScope{TenantID: request.TenantID, LibraryID: request.LibraryID(actor)}
	replayed, err := s.grants.ResumeObjectLibrary(ctx, actor, request)
	if err != nil {
		return empty, err
	}
	if !replayed {
		grant, err := s.authorizer.AuthorizeTenantManage(ctx, actor, request.TenantID)
		if err != nil {
			return empty, err
		}
		fence, err := controller.AuthorizeFenceUse(grant.Fence, grant.Epoch, domain.AuthUseRequest{TenantID: request.TenantID,
			ResourceID: request.TenantID, ActorID: actor, Operation: domain.AuthOperationTenantManage}, grant.Decision)
		if err != nil {
			return empty, err
		}
		if err := s.store.ReserveObjectLibrary(ctx, actor, fence, request); err != nil {
			return empty, err
		}
		if err := s.grants.PublishObjectLibrary(ctx, actor, request, grant); err != nil {
			return empty, err
		}
	}
	return s.get(ctx, actor, scope)
}

func (s objectLibraryLifecycle) get(ctx context.Context, actor string, scope domain.ObjectLibraryScope) (domain.ObjectLibraryMetadata, error) {
	if !scope.Valid() {
		return domain.ObjectLibraryMetadata{}, domain.ErrObjectLibrary
	}
	request, err := objectLibraryReadScope(ctx, s.authorizer, actor, scope.TenantID, domain.ObjectLibraryResourceID(scope.TenantID, scope.LibraryID))
	if err != nil {
		return domain.ObjectLibraryMetadata{}, err
	}
	metadata, found, err := s.store.LookupObjectLibraryMetadata(ctx, request)
	if err != nil || found {
		return metadata, err
	}
	if _, err := s.store.LookupObjectLibrarySources(ctx, request); err != nil {
		return domain.ObjectLibraryMetadata{}, err
	}
	return domain.ObjectLibraryMetadata{TenantID: scope.TenantID, LibraryID: scope.LibraryID, Name: scope.LibraryID}, nil
}

func (s objectLibraryLifecycle) rename(ctx context.Context, actor string, request domain.ObjectLibraryRename) (domain.ObjectLibraryMetadata, error) {
	var empty domain.ObjectLibraryMetadata
	if !request.Valid() {
		return empty, domain.ErrObjectLibrary
	}
	fence, err := s.authorizeUpdate(ctx, actor, request.ObjectLibraryScope)
	if err != nil {
		return empty, err
	}
	return s.store.RenameObjectLibrary(ctx, actor, fence, request)
}

func (s objectLibraryLifecycle) authorizeUpdate(ctx context.Context, actor string, scope domain.ObjectLibraryScope) (domain.AuthFencePreconditions, error) {
	var empty domain.AuthFencePreconditions
	resource := domain.ObjectLibraryResourceID(scope.TenantID, scope.LibraryID)
	read, err := objectLibraryReadScope(ctx, s.authorizer, actor, scope.TenantID, resource)
	if err != nil {
		return empty, err
	}
	grant, err := s.authorizer.AuthorizeCommit(ctx, actor, scope.TenantID, resource)
	if err != nil {
		return empty, err
	}
	fence, err := controller.AuthorizeFenceUse(grant.Fence, grant.Epoch, domain.AuthUseRequest{TenantID: scope.TenantID,
		ResourceID: resource, ActorID: actor, Operation: controller.CommitIntentOperation}, grant.Decision)
	if err != nil || fence != read.AuthorizationFence {
		return empty, controller.ErrAuthorizationChanged
	}
	return fence, nil
}

func objectLibraryReadScope(ctx context.Context, authz *authorizer.Authorizer, actor, tenant, resource string) (controller.AtomicIntentRead, error) {
	grant, err := authz.AuthorizeIntentRead(ctx, actor, tenant, resource)
	if err != nil {
		return controller.AtomicIntentRead{}, err
	}
	fence, err := controller.AuthorizeFenceUse(grant.Fence, grant.Epoch, domain.AuthUseRequest{TenantID: tenant, ResourceID: resource,
		ActorID: actor, Operation: controller.IntentReadOperation}, grant.Decision)
	return controller.AtomicIntentRead{TenantID: tenant, ResourceID: resource, AuthorizationFence: fence}, err
}

func (q consoleDirectoryQuery) objectLibraryMetadata(ctx context.Context, actor, tenant, resource string) (domain.ObjectLibraryMetadata, bool, error) {
	read, err := objectLibraryReadScope(ctx, q.authorizer, actor, tenant, resource)
	if err != nil {
		return domain.ObjectLibraryMetadata{}, false, err
	}
	return q.store.LookupObjectLibraryMetadata(ctx, read)
}

func objectLibraryLifecycleResult(ctx khttp.Context, record domain.ObjectLibraryMetadata, err error) error {
	if err != nil {
		return objectLibraryLifecycleError(err)
	}
	return ctx.Result(http.StatusOK, &v1.ObjectLibraryMetadata{TenantId: record.TenantID, LibraryId: record.LibraryID,
		ResourceId: domain.ObjectLibraryResourceID(record.TenantID, record.LibraryID), Name: record.Name, MetadataRevision: record.Revision, Archived: record.Archived})
}

func objectLibraryLifecycleError(err error) error {
	switch {
	case errors.Is(err, domain.ErrObjectLibrary), errors.Is(err, controller.ErrInvalidRequest), errors.Is(err, grantadmin.ErrInvalid):
		return kerrors.BadRequest("OBJECT_LIBRARY_METADATA_INVALID", "The object library name or scope is invalid")
	case errors.Is(err, controller.ErrForbidden):
		return kerrors.Forbidden("PERMISSION_DENIED", "Permission is required to manage this library")
	case errors.Is(err, controller.ErrIntentNotFound):
		return kerrors.NotFound("OBJECT_LIBRARY_NOT_FOUND", "The object library was not found")
	case errors.Is(err, domain.ErrObjectLibraryNameRevision), errors.Is(err, controller.ErrRevisionConflict):
		return kerrors.Conflict("OBJECT_LIBRARY_NAME_CHANGED", "The saved object library name changed")
	case errors.Is(err, domain.ErrObjectLibraryInUse):
		return kerrors.Conflict("OBJECT_LIBRARY_IN_USE", "This object library is still used by policies or devices")
	case errors.Is(err, domain.ErrObjectLibraryArchived):
		return kerrors.Conflict("OBJECT_LIBRARY_ARCHIVED", "This object library has already been archived")
	case errors.Is(err, domain.ErrObjectLibraryOperation):
		return kerrors.Conflict("OBJECT_LIBRARY_OPERATION_CHANGED", "This operation was already used with different details")
	case errors.Is(err, controller.ErrAuthorizationChanged), errors.Is(err, grantadmin.ErrConflict):
		return kerrors.Conflict("AUTHORIZATION_CHANGED", "Permissions changed while saving the object library")
	default:
		return kerrors.ServiceUnavailable("OBJECT_LIBRARY_METADATA_UNAVAILABLE", "The object library change could not be confirmed")
	}
}
