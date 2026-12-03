package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"time"

	kerrors "github.com/go-kratos/kratos/v2/errors"
	khttp "github.com/go-kratos/kratos/v2/transport/http"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/adapters/postgres"
	"switchyard/internal/auth/authorizer"
	"switchyard/internal/auth/grantadmin"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/binding"
	"switchyard/internal/service/browserwrite"
	"switchyard/internal/service/inventory"
	"switchyard/internal/service/planerror"
)

type devicePolicyBrowser struct {
	auth      inventory.Authenticator
	authz     *authorizer.Authorizer
	store     *etcd.Store
	grants    *grantadmin.PolicyPackageGrants
	commit    *controller.CommitService
	targets   []etcd.RoutedResourceScope
	verifiers map[domain.NodeRecoveryScope]string
}

func attachDevicePolicy(server *khttp.Server, config serveConfig, auth inventory.Authenticator, authz *authorizer.Authorizer, store *etcd.Store, ledger *postgres.GrantLedger, admission identityAdmission, commit *controller.CommitService) error {
	publisher, err := grantadmin.New(ledger, store, config.Recovery.Epoch)
	if err != nil {
		return err
	}
	grants, err := grantadmin.NewPolicyPackageGrants(ledger, store, authz, publisher)
	if err != nil {
		return err
	}
	verifiers, err := devicePolicyTargetSettings(config.DevicePolicyTargets, config.RoutedCoordinator)
	if err != nil {
		return err
	}
	service := devicePolicyBrowser{auth: auth, authz: authz, store: store, grants: grants, commit: commit, targets: config.RoutedCoordinator, verifiers: verifiers}
	server.Route("/").GET("/v1/device-policy/preview", service.preview)
	server.Route("/").GET(devicePolicyTargetPath, service.targetStatus)
	server.Route("/").GET("/v1/device-policy/egresses", service.egressOptions)
	write := khttp.NewServer(khttp.Timeout(15 * time.Second))
	write.Route("/").POST("/v1/device-policy:open", service.open)
	write.Route("/").POST("/v1/device-policy:prepare", service.prepare)
	write.Route("/").POST(devicePolicyBatchPath, service.prepareBatch)
	write.Route("/").POST("/v1/device-policy:submit", service.submit)
	write.Route("/").POST(devicePolicyTargetStartPath, service.startTarget)
	guard, err := browserwrite.NewRestricted(config.BrowserOrigin, admission.guard(write))
	if err != nil {
		return err
	}
	for _, path := range []string{"/v1/device-policy:open", "/v1/device-policy:prepare", "/v1/device-policy:submit", devicePolicyTargetStartPath, devicePolicyBatchPath} {
		server.Handle(path, guard)
	}
	return nil
}

func deviceSubject(in *v1.RoleBindingSubject) domain.RoleBindingSubject {
	return domain.RoleBindingSubject{TenantID: in.GetTenantId(), NodeID: in.GetNodeId(), IngressPointID: in.GetIngressPointId(), SubjectID: in.GetSubjectId()}
}

func (s devicePolicyBrowser) roleScope(ctx context.Context, actor string, subject domain.RoleBindingSubject, grantAccess bool) (domain.NodeRecoveryScope, error) {
	if !subject.Valid() {
		return domain.NodeRecoveryScope{}, controller.ErrInvalidRequest
	}
	role := domain.RoleBindingResourceID(subject)
	grant, err := s.authz.AuthorizeIntentRead(ctx, actor, subject.TenantID, role)
	use := domain.AuthUseRequest{TenantID: subject.TenantID, ResourceID: role, ActorID: actor, Operation: domain.AuthOperationIntentRead}
	allocate := grantAccess && errors.Is(err, controller.ErrForbidden)
	if allocate {
		grant, err = s.authz.AuthorizeTenantManage(ctx, actor, subject.TenantID)
		use.ResourceID, use.Operation = subject.TenantID, domain.AuthOperationTenantManage
	}
	if err != nil {
		return domain.NodeRecoveryScope{}, err
	}
	fence, err := controller.AuthorizeFenceUse(grant.Fence, grant.Epoch, use, grant.Decision)
	if err != nil {
		return domain.NodeRecoveryScope{}, err
	}
	record, err := s.store.LookupIngressSubject(ctx, subject.TenantID, subject.SubjectID, actor, fence)
	if err != nil {
		return domain.NodeRecoveryScope{}, err
	}
	if record == nil || record.Discovery == nil || record.NodeID != subject.NodeID || record.IngressPointID != subject.IngressPointID {
		return domain.NodeRecoveryScope{}, controller.ErrIntentNotFound
	}
	if allocate {
		if err := s.grants.GrantDevicePolicyRole(ctx, actor, subject, grant); err != nil {
			return domain.NodeRecoveryScope{}, err
		}
	}
	return domain.NodeRecoveryScope{TenantID: subject.TenantID, NodeID: subject.NodeID, NamespaceID: record.Discovery.NamespaceID}, nil
}

func (s devicePolicyBrowser) authorizedTarget(ctx context.Context, actor, tenant, resource string) (controller.AtomicCommit, error) {
	var empty controller.AtomicCommit
	if !domain.ValidPolicyPackageScope(tenant, resource) {
		return empty, controller.ErrInvalidRequest
	}
	grant, err := s.authz.AuthorizeCommit(ctx, actor, tenant, resource)
	if err != nil {
		return empty, err
	}
	fence, err := controller.AuthorizeFenceUse(grant.Fence, grant.Epoch, domain.AuthUseRequest{
		TenantID: tenant, ResourceID: resource, ActorID: actor, Operation: controller.CommitIntentOperation,
	}, grant.Decision)
	if err != nil {
		return empty, err
	}
	return controller.AtomicCommit{TenantID: tenant, ResourceID: resource, ActorID: actor, AuthorizationFence: fence}, nil
}

func (s devicePolicyBrowser) findTarget(ctx context.Context, actor string, scope domain.NodeRecoveryScope) (controller.AtomicCommit, *domain.LinuxBlockScope, error) {
	var selected controller.AtomicCommit
	var destinations *domain.LinuxBlockScope
	targets := s.targets
	if resource := domain.EnrolledPolicyTargetResourceID(scope); resource != "" && s.verifiers[scope] == "" {
		targets = append(slices.Clone(s.targets), etcd.RoutedResourceScope{TenantID: scope.TenantID, ResourceID: resource})
	}
	for _, candidate := range targets {
		if candidate.TenantID != scope.TenantID {
			continue
		}
		request, err := s.authorizedTarget(ctx, actor, candidate.TenantID, candidate.ResourceID)
		if errors.Is(err, controller.ErrForbidden) {
			continue
		}
		if err != nil {
			return controller.AtomicCommit{}, nil, err
		}
		revision, traffic, err := s.store.DevicePolicyTarget(ctx, request, scope)
		if err != nil {
			return controller.AtomicCommit{}, nil, err
		}
		if traffic == nil {
			continue
		}
		if selected.ResourceID != "" && selected.ResourceID != request.ResourceID {
			return controller.AtomicCommit{}, nil, nil
		}
		request.ExpectedRevision = revision
		selected = request
		destinations = traffic
	}
	return selected, destinations, nil
}

func (s devicePolicyBrowser) open(ctx khttp.Context) error {
	var in v1.OpenDevicePolicyRequest
	if err := bindPolicyPackageHTTP(ctx, &in, 12<<10); err != nil {
		return err
	}
	actor, err := tenantMemberActor(ctx, s.auth)
	if err != nil {
		return err
	}
	subject := deviceSubject(in.Subject)
	scope, err := s.roleScope(ctx, actor, subject, true)
	if err != nil {
		return devicePolicyError(err)
	}
	current, found, err := s.store.LookupDevicePolicyRoleDeployment(ctx, actor, scope, subject, s.authz)
	if err != nil {
		return devicePolicyError(err)
	}
	meshManaged, mesh, err := s.deviceMeshContext(ctx, actor, scope, subject)
	if err != nil {
		return devicePolicyError(err)
	}
	var destinations *domain.LinuxBlockScope
	if !meshManaged {
		_, destinations, err = s.findTarget(ctx, actor, scope)
		if err != nil {
			return devicePolicyError(err)
		}
		if _, err := s.authz.AuthorizeCommit(ctx, actor, subject.TenantID, domain.RoleBindingResourceID(subject)); err != nil {
			destinations = nil
		}
	}
	config := domain.RoleBindingIntent{SchemaVersion: domain.RoleBindingIntentVersion, Subject: subject}
	output := &v1.DevicePolicyState{Subject: in.Subject, NodeRevision: current.NodeRevision, NamespaceId: scope.NamespaceID,
		PreparationAvailable: destinations != nil, MeshManaged: meshManaged, Mesh: mesh}
	if destinations == nil && !meshManaged {
		output.TargetVerificationAvailable = s.targetVerificationAvailable(ctx, actor, scope)
	}
	if destinations != nil {
		output.TrafficScope = &v1.DevicePolicyTrafficScope{
			InternetDestinations:   devicePolicyPrefixes(destinations.InternetDestinations),
			InternalDestinations:   devicePolicyPrefixes(destinations.InternalDestinations),
			ManagementDestinations: devicePolicyPrefixes(destinations.ManagementDestinations),
		}
	}
	if found {
		config = current.Version.Intent
		output.RoleRevision = current.Version.Revision
		output.Installation = &v1.DevicePolicyInstallation{ResourceId: current.ResourceID, WorkId: current.WorkID,
			Revision: current.TargetRevision, PlanHash: current.PlanHash}
	}
	output.Binding = binding.DevicePolicyBindingConfig(config)
	return ctx.Result(http.StatusOK, output)
}

func (s devicePolicyBrowser) deviceMeshContext(ctx context.Context, actor string, scope domain.NodeRecoveryScope,
	subject domain.RoleBindingSubject,
) (bool, *v1.DevicePolicyMeshContext, error) {
	role := domain.RoleBindingResourceID(subject)
	grant, err := s.authz.AuthorizeIntentRead(ctx, actor, scope.TenantID, role)
	if err != nil {
		return false, nil, err
	}
	fence, err := observedTopologyFence(grant, actor, scope.TenantID, role, controller.IntentReadOperation)
	if err != nil {
		return false, nil, err
	}
	owner, managed, err := s.store.DeviceMeshOwner(ctx, controller.AtomicCommit{TenantID: scope.TenantID, ResourceID: role,
		ActorID: actor, AuthorizationFence: fence}, scope)
	if err != nil || !managed || owner == "" {
		return managed, nil, err
	}
	grant, err = s.authz.AuthorizeIntentRead(ctx, actor, scope.TenantID, owner)
	if errors.Is(err, controller.ErrForbidden) {
		return true, nil, nil
	}
	if err != nil {
		return true, nil, err
	}
	ownerFence, err := observedTopologyFence(grant, actor, scope.TenantID, owner, controller.IntentReadOperation)
	if err != nil || ownerFence != fence {
		return true, nil, controller.ErrAuthorizationChanged
	}
	row, found, err := s.store.LookupPolicyPackage(ctx, controller.AtomicIntentRead{TenantID: scope.TenantID,
		ResourceID: owner, AuthorizationFence: fence})
	if err != nil || !found || row.PublishedRevision == 0 {
		return true, nil, err
	}
	mesh := &v1.DevicePolicyMeshContext{ResourceId: owner, Name: row.Name, Revision: row.PublishedRevision}
	if !row.Archived {
		if target, err := s.authorizedTarget(ctx, actor, scope.TenantID, owner); err == nil && target.AuthorizationFence == fence {
			mesh.CanPrepare = true
		}
	}
	return true, mesh, nil
}

func (s devicePolicyBrowser) readDeviceSummary(work binding.WorkReader) binding.DeviceSummaryReader {
	return func(ctx context.Context, actor string, subject domain.RoleBindingSubject) (*v1.RegisteredDevicePolicySummary, error) {
		scope, err := s.roleScope(ctx, actor, subject, false)
		if errors.Is(err, controller.ErrIntentNotFound) {
			return nil, nil // Operator-registered roles use the legacy binding store.
		}
		if err != nil {
			return nil, devicePolicyError(err)
		}
		current, found, err := s.store.LookupDevicePolicyRoleDeployment(ctx, actor, scope, subject, s.authz)
		if err != nil {
			return nil, devicePolicyError(err)
		}
		summary := &v1.RegisteredDevicePolicySummary{}
		if !found {
			return summary, nil
		}
		if intent := current.Version.Intent; intent.Managed {
			summary.Managed, summary.PolicyResourceId, summary.PolicyRevision = true, intent.Policy.ResourceID, intent.Policy.Revision
		}
		// The role can be read independently of its deployment history.
		entry, workErr := work.GetCommitWorkForActor(ctx, actor, &v1.GetCommitWorkRequest{
			TenantId: scope.TenantID, ResourceId: current.ResourceID, WorkId: current.WorkID,
		})
		if workErr == nil && entry != nil && entry.TenantId == scope.TenantID && entry.ResourceId == current.ResourceID &&
			entry.WorkId == current.WorkID && entry.Revision == current.TargetRevision && entry.PlanHash == current.PlanHash {
			summary.InstallationPhase = entry.GetRoutedInstallation().GetPhase()
		}
		return summary, nil
	}
}

func (s devicePolicyBrowser) prepare(ctx khttp.Context) error {
	var in v1.PrepareDevicePolicyRequest
	if err := bindPolicyPackageHTTP(ctx, &in, 48<<10); err != nil {
		return err
	}
	actor, err := tenantMemberActor(ctx, s.auth)
	if err != nil {
		return err
	}
	subject := deviceSubject(in.Subject)
	intent, err := binding.ParseDevicePolicyBinding(subject, in.Binding)
	if err != nil || in.ExpectedNodeRevision == nil || in.ExpectedRoleRevision == nil || in.OperationId == "" {
		return devicePolicyError(controller.ErrInvalidRequest)
	}
	scope, err := s.roleScope(ctx, actor, subject, false)
	if err != nil {
		return devicePolicyError(err)
	}
	target, destinations, err := s.findTarget(ctx, actor, scope)
	if err != nil {
		return devicePolicyError(err)
	}
	if destinations == nil {
		return kerrors.New(http.StatusPreconditionFailed, "DEVICE_POLICY_UNAVAILABLE", "No verified native deployment target is available")
	}
	view, err := s.store.StartDevicePolicyPreparation(ctx, target, in.OperationId, domain.DevicePolicyDeploymentChange{
		Scope: scope, Binding: intent, ExpectedNodeRevision: *in.ExpectedNodeRevision, ExpectedRoleRevision: *in.ExpectedRoleRevision,
	}, s.authz)
	if err != nil {
		return devicePolicyError(err)
	}
	return ctx.Result(http.StatusOK, devicePolicyPreviewMessage(view, target.ResourceID, ""))
}

func devicePolicyPrefixes(raw []netip.Prefix) []string {
	out := make([]string, len(raw))
	for index, prefix := range raw {
		out[index] = prefix.String()
	}
	return out
}

func (s devicePolicyBrowser) preview(ctx khttp.Context) error {
	actor, err := tenantMemberActor(ctx, s.auth)
	if err != nil {
		return err
	}
	r := ctx.Request()
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || r.ContentLength != 0 || len(r.URL.RawQuery) > 4096 || len(query) != 3 ||
		len(query["tenantId"]) != 1 || len(query["targetResourceId"]) != 1 || len(query["preparationId"]) != 1 {
		return devicePolicyError(controller.ErrInvalidRequest)
	}
	target, err := s.authorizedTarget(ctx, actor, query.Get("tenantId"), query.Get("targetResourceId"))
	if err != nil {
		return devicePolicyError(err)
	}
	view, err := s.store.GetDevicePolicyPreparation(ctx, target, query.Get("preparationId"), s.authz)
	if err != nil {
		return devicePolicyError(err)
	}
	planHash := ""
	if view.State == "ready" && len(view.Candidate) != 0 {
		planHash, err = s.commit.PreviewPlan(ctx, controller.PreviewIntentRequest{
			TenantID: target.TenantID, ResourceID: target.ResourceID, ActorID: actor,
			Candidate: view.Candidate, ExpectedRevision: view.BaseRevision, CreateIfAbsent: view.BaseRevision == 0,
		})
		if err != nil {
			return devicePolicyError(err)
		}
		if planHash == "" {
			return devicePolicyError(controller.ErrOutcomeUnknown)
		}
	}
	return ctx.Result(http.StatusOK, devicePolicyPreviewMessage(view, target.ResourceID, planHash))
}

func (s devicePolicyBrowser) submit(ctx khttp.Context) error {
	var in v1.SubmitDevicePolicyRequest
	if err := bindPolicyPackageHTTP(ctx, &in, 12<<10); err != nil {
		return err
	}
	actor, err := tenantMemberActor(ctx, s.auth)
	if err != nil {
		return err
	}
	target, err := s.authorizedTarget(ctx, actor, in.TenantId, in.TargetResourceId)
	if err != nil {
		return devicePolicyError(err)
	}
	original, err := s.store.ReadDevicePolicyPublicationCandidate(ctx, target, in.PreparationId, s.authz)
	if err != nil {
		return devicePolicyError(err)
	}
	precondition := controller.UpdateRevision
	if original.BaseRevision == 0 {
		precondition = controller.CreateIfAbsent
	}
	work, err := s.commit.Submit(ctx, controller.CommitRequest{TenantID: target.TenantID, ResourceID: target.ResourceID, ActorID: actor,
		RequestID: in.OperationId, IdempotencyKey: in.OperationId, PlanHash: in.PlanHash, Precondition: precondition,
		ExpectedRevision: original.BaseRevision, Content: original.Candidate,
	})
	if err != nil {
		return devicePolicyError(err)
	}
	return ctx.Result(http.StatusOK, &v1.DevicePolicyInstallation{ResourceId: target.ResourceID, WorkId: work.WorkID,
		Revision: work.Revision, PlanHash: in.PlanHash})
}

func devicePolicyPreviewMessage(view etcd.DevicePolicyPreparationView, target, planHash string) *v1.DevicePolicyPreview {
	return &v1.DevicePolicyPreview{PreparationId: view.JobID, TargetResourceId: target, State: view.State,
		ExpiresAt: view.ExpiresAt, FailureCode: view.FailureCode, PlanHash: planHash}
}

func devicePolicyError(err error) error {
	switch {
	case errors.Is(err, controller.ErrInvalidRequest):
		return kerrors.BadRequest("INVALID_DEVICE_POLICY", "Invalid device policy request")
	case errors.Is(err, controller.ErrForbidden):
		return kerrors.Forbidden("PERMISSION_DENIED", "Access is denied")
	case errors.Is(err, controller.ErrIntentNotFound), errors.Is(err, etcd.ErrPreparationNotFound):
		return kerrors.NotFound("DEVICE_POLICY_NOT_FOUND", "Device policy or preparation was not found")
	case errors.Is(err, controller.ErrRevisionConflict), errors.Is(err, controller.ErrPlanConflict), errors.Is(err, controller.ErrAuthorizationChanged),
		errors.Is(err, controller.ErrIdempotencyConflict), errors.Is(err, etcd.ErrPreparationBusy), errors.Is(err, grantadmin.ErrConflict):
		return kerrors.Conflict("DEVICE_POLICY_CHANGED", "Device policy or its inputs changed")
	case errors.Is(err, controller.ErrPlanRejected):
		return planerror.Rejected(err)
	case errors.Is(err, domain.ErrRoleBindingFacts):
		return planerror.Rejected(controller.RejectCompilation(compiler.CompileDiagnostic{Code: "device-source-unverified"}))
	default:
		slog.Warn("device policy operation unavailable", "error", err)
		return kerrors.ServiceUnavailable("DEVICE_POLICY_UNAVAILABLE", "Device policy is temporarily unavailable")
	}
}
