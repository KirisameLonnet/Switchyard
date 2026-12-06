package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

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
	work      binding.WorkReader
	targets   []etcd.RoutedResourceScope
	verifiers map[domain.NodeRecoveryScope]string
}

func attachDevicePolicy(server *khttp.Server, config serveConfig, auth inventory.Authenticator, authz *authorizer.Authorizer, store *etcd.Store, ledger *postgres.GrantLedger, admission identityAdmission, commit *controller.CommitService, work binding.WorkReader) error {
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
	service := devicePolicyBrowser{auth: auth, authz: authz, store: store, grants: grants, commit: commit, work: work, targets: config.RoutedCoordinator, verifiers: verifiers}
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
	scope := domain.NodeRecoveryScope{TenantID: subject.TenantID, NodeID: subject.NodeID, NamespaceID: record.Discovery.NamespaceID}
	if err := s.store.CheckDevicePolicyScopeRetirement(ctx, scope, use, fence); err != nil {
		return domain.NodeRecoveryScope{}, err
	}
	if allocate {
		if _, _, err := s.findTarget(ctx, actor, scope, subject); err != nil {
			return domain.NodeRecoveryScope{}, err
		}
		if err := s.grants.GrantDevicePolicyRole(ctx, actor, subject, grant); err != nil {
			return domain.NodeRecoveryScope{}, err
		}
	}
	return scope, nil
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

func (s devicePolicyBrowser) findTarget(ctx context.Context, actor string, scope domain.NodeRecoveryScope, subject domain.RoleBindingSubject) (controller.AtomicCommit, *domain.LinuxBlockScope, error) {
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
		revision, traffic, err := s.store.DevicePolicyTarget(ctx, request, scope, subject)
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
		return logDevicePolicyMappedError(ctx, "open", "http", "", err, "invalid-http-body")
	}
	subject := deviceSubject(in.Subject)
	scopeLabel := devicePolicySubjectScope(subject, "")
	actor, err := tenantMemberActor(ctx, s.auth)
	if err != nil {
		return logDevicePolicyMappedError(ctx, "open", scopeLabel, "", err, "authentication-failed")
	}
	scope, err := s.roleScope(ctx, actor, subject, true)
	if err != nil {
		return devicePolicyRejection(ctx, "open", scopeLabel, "", err)
	}
	scopeLabel = devicePolicySubjectScope(subject, scope.NamespaceID)
	current, found, err := s.store.LookupDevicePolicyRoleDeployment(ctx, actor, scope, subject, s.authz)
	if err != nil {
		return devicePolicyRejection(ctx, "open", scopeLabel, "", err)
	}
	meshManaged, mesh, installation, err := s.deviceMeshContext(ctx, actor, scope, subject, nil)
	if err != nil {
		return devicePolicyRejection(ctx, "open", scopeLabel, "", err)
	}
	var destinations *domain.LinuxBlockScope
	if !meshManaged {
		_, destinations, err = s.findTarget(ctx, actor, scope, subject)
		if err != nil {
			return devicePolicyRejection(ctx, "open", scopeLabel, "", err)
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
	if installation != nil {
		output.Installation = &v1.DevicePolicyInstallation{ResourceId: installation.ResourceId, WorkId: installation.WorkId,
			Revision: installation.Revision, PlanHash: installation.PlanHash}
	}
	output.Binding = binding.DevicePolicyBindingConfig(config)
	return ctx.Result(http.StatusOK, output)
}

type deviceMeshReadKey struct {
	tenant, owner, actor string
	revision             uint64
	fence                domain.AuthFencePreconditions
}

type deviceMeshRead struct {
	release      etcd.DeviceMeshRelease
	work         *v1.GetCommitWorkResponse
	workResolved bool
}

func (s devicePolicyBrowser) deviceMeshContext(ctx context.Context, actor string, scope domain.NodeRecoveryScope,
	subject domain.RoleBindingSubject, batch map[deviceMeshReadKey]*deviceMeshRead,
) (bool, *v1.DevicePolicyMeshContext, *v1.GetCommitWorkResponse, error) {
	role := domain.RoleBindingResourceID(subject)
	grant, err := s.authz.AuthorizeIntentRead(ctx, actor, scope.TenantID, role)
	if err != nil {
		return false, nil, nil, err
	}
	fence, err := observedTopologyFence(grant, actor, scope.TenantID, role, controller.IntentReadOperation)
	if err != nil {
		return false, nil, nil, err
	}
	owner, managed, err := s.store.DeviceMeshOwner(ctx, controller.AtomicCommit{TenantID: scope.TenantID, ResourceID: role,
		ActorID: actor, AuthorizationFence: fence}, scope)
	if err != nil || !managed || owner == "" {
		return managed, nil, nil, err
	}
	grant, err = s.authz.AuthorizeIntentRead(ctx, actor, scope.TenantID, owner)
	if errors.Is(err, controller.ErrForbidden) {
		return true, nil, nil, nil
	}
	if err != nil {
		return true, nil, nil, err
	}
	ownerFence, err := observedTopologyFence(grant, actor, scope.TenantID, owner, controller.IntentReadOperation)
	if err != nil || ownerFence != fence {
		return true, nil, nil, controller.ErrAuthorizationChanged
	}
	row, found, err := s.store.LookupPolicyPackage(ctx, controller.AtomicIntentRead{TenantID: scope.TenantID,
		ResourceID: owner, AuthorizationFence: fence})
	if err != nil || !found || row.PublishedRevision == 0 {
		return true, nil, nil, err
	}
	mesh := &v1.DevicePolicyMeshContext{ResourceId: owner, Name: row.Name, Revision: row.PublishedRevision}
	if batch == nil && !row.Archived {
		if target, err := s.authorizedTarget(ctx, actor, scope.TenantID, owner); err == nil && target.AuthorizationFence == fence {
			mesh.CanPrepare = true
		}
	}
	key := deviceMeshReadKey{tenant: scope.TenantID, owner: owner, actor: actor, revision: row.PublishedRevision, fence: fence}
	read := batch[key]
	if read == nil {
		release, err := s.store.ReadDeviceMeshRelease(ctx, controller.AtomicCommit{TenantID: scope.TenantID,
			ResourceID: owner, ActorID: actor, ExpectedRevision: row.PublishedRevision, AuthorizationFence: fence})
		if err != nil {
			if errors.Is(err, controller.ErrAuthorizationChanged) {
				return true, nil, nil, err
			}
			return true, mesh, nil, nil
		}
		read = &deviceMeshRead{release: release}
		if batch != nil {
			batch[key] = read
		}
	}
	mesh.Paths = projectPublishedDevicePaths(read.release.Paths, scope, subject)
	if mesh.Paths == nil {
		return true, mesh, nil, nil
	}
	withdrawing := len(mesh.Paths.Paths) == 0
	if withdrawing && !pendingMeshDeviceWithdrawal(read.release, scope, subject, nil) {
		return false, nil, nil, nil
	}
	if !read.workResolved {
		read.workResolved = true
		if s.work != nil {
			entry, err := s.work.GetCommitWorkForActor(ctx, actor, &v1.GetCommitWorkRequest{
				TenantId: scope.TenantID, ResourceId: owner, WorkId: read.release.WorkID,
			})
			if err == nil && entry != nil && entry.TenantId == scope.TenantID && entry.ResourceId == owner &&
				entry.Revision == row.PublishedRevision && entry.WorkId == read.release.WorkID && entry.PlanHash == read.release.PlanHash {
				read.work = entry
			}
		}
	}
	if withdrawing {
		if !pendingMeshDeviceWithdrawal(read.release, scope, subject, read.work) {
			return false, nil, nil, nil
		}
		mesh.CanPrepare = false
	} else if mesh.CanPrepare {
		withdrawal, available := describeMeshDeviceWithdrawal(read.release.Paths, scope, subject)
		mesh.CanWithdraw, mesh.OtherDevices = available, withdrawal.remaining
	}
	if read.work == nil {
		for _, path := range mesh.Paths.Paths {
			path.ForwardNodeIds, path.ReturnNodeIds = nil, nil
		}
	}
	return true, mesh, read.work, nil
}

func pendingMeshDeviceWithdrawal(release etcd.DeviceMeshRelease, scope domain.NodeRecoveryScope, subject domain.RoleBindingSubject, work *v1.GetCommitWorkResponse) bool {
	origin := compiler.RouteScope{NodeID: scope.NodeID, NamespaceID: scope.NamespaceID}
	withdrawn := release.WithdrawnRoles[origin]
	// roleScope has already checked this ingress against the immutable,
	// tenant-wide reservation for the subject ID used by older PF releases.
	legacy := !domain.IsRoleBindingResourceID(subject.SubjectID) && slices.Contains(withdrawn, subject.SubjectID)
	if scope.TenantID != subject.TenantID || scope.NodeID != subject.NodeID ||
		!legacy && !slices.Contains(withdrawn, domain.RoleBindingResourceID(subject)) {
		return false
	}
	status := work.GetRoutedInstallation()
	return status.GetPhase() != v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED ||
		work.GetWorkId() != release.WorkID || work.GetPlanHash() != release.PlanHash ||
		status.GetDesiredRevision() != work.GetRevision()
}

func projectPublishedDevicePaths(pins []compiler.MeshPathPin, scope domain.NodeRecoveryScope, subject domain.RoleBindingSubject) *v1.PublishedDevicePaths {
	if scope.TenantID != subject.TenantID || scope.NodeID != subject.NodeID {
		return nil
	}
	origin := compiler.RouteScope{NodeID: scope.NodeID, NamespaceID: scope.NamespaceID}
	result := &v1.PublishedDevicePaths{}
	for _, pin := range pins {
		if pin.SubjectID != subject.SubjectID || len(pin.Forward) == 0 || pin.Forward[0] != origin {
			continue
		}
		if pin.OriginIngressPointID == "" {
			return nil // Older releases may lack the binding's access-point identity.
		}
		if pin.OriginIngressPointID != subject.IngressPointID {
			continue
		}
		path := &v1.PublishedDevicePath{Source: pin.Source.String(), Destination: pin.Destination.String(), EgressId: pin.EgressID}
		for _, hop := range pin.Forward {
			path.ForwardNodeIds = append(path.ForwardNodeIds, hop.NodeID)
		}
		for _, hop := range pin.Return {
			path.ReturnNodeIds = append(path.ReturnNodeIds, hop.NodeID)
		}
		result.Paths = append(result.Paths, path)
	}
	return result
}

func publishedDeviceNativeHealth(paths *v1.PublishedDevicePaths, work *v1.RoutedInstallationStatus) v1.RoleBindingNativeHealth {
	ranks := []v1.RoleBindingNativeHealth{
		v1.RoleBindingNativeHealth_ROLE_BINDING_NATIVE_HEALTH_FRESH,
		v1.RoleBindingNativeHealth_ROLE_BINDING_NATIVE_HEALTH_STALE,
		v1.RoleBindingNativeHealth_ROLE_BINDING_NATIVE_HEALTH_UNOBSERVED,
		v1.RoleBindingNativeHealth_ROLE_BINDING_NATIVE_HEALTH_UNKNOWN,
		v1.RoleBindingNativeHealth_ROLE_BINDING_NATIVE_HEALTH_CONFLICTED,
	}
	nodes := map[string]bool{}
	for _, path := range paths.GetPaths() {
		for _, id := range path.ForwardNodeIds {
			nodes[id] = true
		}
		for _, id := range path.ReturnNodeIds {
			nodes[id] = true
		}
	}
	if len(nodes) == 0 {
		return v1.RoleBindingNativeHealth_ROLE_BINDING_NATIVE_HEALTH_UNKNOWN
	}
	worst := 0
	observed := map[string]bool{}
	for _, node := range work.GetNodes() {
		if !nodes[node.NodeId] {
			continue
		}
		observed[node.NodeId] = true
		rank := slices.Index(ranks, node.NativeHealth)
		if rank == -1 {
			rank = 3
		}
		worst = max(worst, rank)
	}
	if len(observed) != len(nodes) {
		worst = max(worst, 3)
	}
	return ranks[worst]
}

func (s devicePolicyBrowser) newDeviceSummaryReader() binding.DeviceSummaryReader {
	batch := make(map[deviceMeshReadKey]*deviceMeshRead)
	return func(ctx context.Context, actor string, subject domain.RoleBindingSubject) (*v1.RegisteredDevicePolicySummary, error) {
		scope, err := s.roleScope(ctx, actor, subject, false)
		if errors.Is(err, controller.ErrIntentNotFound) {
			return nil, nil // Operator-registered roles use the legacy binding store.
		}
		if err != nil {
			return nil, devicePolicyError(err)
		}
		meshManaged, mesh, entry, err := s.deviceMeshContext(ctx, actor, scope, subject, batch)
		if err != nil {
			return nil, devicePolicyError(err)
		}
		if meshManaged {
			summary := &v1.RegisteredDevicePolicySummary{MeshManaged: true}
			if mesh != nil {
				summary.MeshPaths = mesh.Paths
				if mesh.Paths != nil {
					summary.Managed, summary.PolicyResourceId, summary.PolicyRevision = true, mesh.ResourceId, mesh.Revision
					installation := entry.GetRoutedInstallation()
					summary.InstallationPhase = installation.GetPhase()
					if len(mesh.Paths.GetPaths()) == 0 && summary.InstallationPhase == v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_UNSPECIFIED {
						summary.InstallationPhase = v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_AWAITING_CONFIRMATION
					}
					summary.MeshNativeHealth = publishedDeviceNativeHealth(mesh.Paths, installation)
				}
			}
			return summary, nil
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
		entry, workErr := s.work.GetCommitWorkForActor(ctx, actor, &v1.GetCommitWorkRequest{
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
		return logDevicePolicyMappedError(ctx, "prepare", "http", "", err, "invalid-http-body")
	}
	subject := deviceSubject(in.Subject)
	scopeLabel := devicePolicySubjectScope(subject, "")
	actor, err := tenantMemberActor(ctx, s.auth)
	if err != nil {
		return logDevicePolicyMappedError(ctx, "prepare", scopeLabel, in.OperationId, err, "authentication-failed")
	}
	intent, err := binding.ParseDevicePolicyBinding(subject, in.Binding)
	if err != nil || in.ExpectedNodeRevision == nil || in.ExpectedRoleRevision == nil || in.OperationId == "" {
		return devicePolicyRejection(ctx, "prepare", scopeLabel, in.OperationId, controller.ErrInvalidRequest)
	}
	scope, err := s.roleScope(ctx, actor, subject, false)
	if err != nil {
		return devicePolicyRejection(ctx, "prepare", scopeLabel, in.OperationId, err)
	}
	scopeLabel = devicePolicySubjectScope(subject, scope.NamespaceID)
	target, destinations, err := s.findTarget(ctx, actor, scope, subject)
	if err != nil {
		return devicePolicyRejection(ctx, "prepare", scopeLabel, in.OperationId, err)
	}
	if destinations == nil {
		return logDevicePolicyMappedError(ctx, "prepare", scopeLabel, in.OperationId,
			kerrors.New(http.StatusPreconditionFailed, "DEVICE_POLICY_UNAVAILABLE", "No verified native deployment target is available"),
			"target-unavailable")
	}
	view, err := s.store.StartDevicePolicyPreparation(ctx, target, in.OperationId, domain.DevicePolicyDeploymentChange{
		Scope: scope, Binding: intent, ExpectedNodeRevision: *in.ExpectedNodeRevision, ExpectedRoleRevision: *in.ExpectedRoleRevision,
	}, s.authz)
	if err != nil {
		return devicePolicyRejection(ctx, "prepare", scopeLabel, in.OperationId, err)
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
		return logDevicePolicyMappedError(ctx, "preview", "http", "", err, "authentication-failed")
	}
	r := ctx.Request()
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || r.ContentLength != 0 || len(r.URL.RawQuery) > 4096 || len(query) != 3 ||
		len(query["tenantId"]) != 1 || len(query["targetResourceId"]) != 1 || len(query["preparationId"]) != 1 {
		return devicePolicyRejection(ctx, "preview", "http", "", controller.ErrInvalidRequest)
	}
	prepID := query.Get("preparationId")
	scopeLabel := devicePolicyTargetScope(query.Get("tenantId"), query.Get("targetResourceId"))
	target, err := s.authorizedTarget(ctx, actor, query.Get("tenantId"), query.Get("targetResourceId"))
	if err != nil {
		return devicePolicyRejection(ctx, "preview", scopeLabel, prepID, err)
	}
	view, err := s.store.GetDevicePolicyPreparation(ctx, target, prepID, s.authz)
	if err != nil {
		return devicePolicyRejection(ctx, "preview", scopeLabel, prepID, err)
	}
	planHash := ""
	if view.State == "ready" && len(view.Candidate) != 0 {
		planHash, err = s.commit.PreviewPlan(ctx, controller.PreviewIntentRequest{
			TenantID: target.TenantID, ResourceID: target.ResourceID, ActorID: actor,
			Candidate: view.Candidate, ExpectedRevision: view.BaseRevision, CreateIfAbsent: view.BaseRevision == 0,
		})
		if err != nil {
			return devicePolicyRejection(ctx, "preview", scopeLabel, prepID, err)
		}
		if planHash == "" {
			return devicePolicyRejection(ctx, "preview", scopeLabel, prepID, controller.ErrOutcomeUnknown)
		}
	}
	return ctx.Result(http.StatusOK, devicePolicyPreviewMessage(view, target.ResourceID, planHash))
}

func (s devicePolicyBrowser) submit(ctx khttp.Context) error {
	var in v1.SubmitDevicePolicyRequest
	if err := bindPolicyPackageHTTP(ctx, &in, 12<<10); err != nil {
		return logDevicePolicyMappedError(ctx, "submit", "http", "", err, "invalid-http-body")
	}
	scopeLabel := devicePolicyTargetScope(in.TenantId, in.TargetResourceId)
	opID := in.OperationId
	if opID == "" {
		opID = in.PreparationId
	}
	actor, err := tenantMemberActor(ctx, s.auth)
	if err != nil {
		return logDevicePolicyMappedError(ctx, "submit", scopeLabel, opID, err, "authentication-failed")
	}
	target, err := s.authorizedTarget(ctx, actor, in.TenantId, in.TargetResourceId)
	if err != nil {
		return devicePolicyRejection(ctx, "submit", scopeLabel, opID, err)
	}
	original, err := s.store.ReadDevicePolicyPublicationCandidate(ctx, target, in.PreparationId, s.authz)
	if err != nil {
		return devicePolicyRejection(ctx, "submit", scopeLabel, opID, err)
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
		return devicePolicyRejection(ctx, "submit", scopeLabel, opID, err)
	}
	return ctx.Result(http.StatusOK, &v1.DevicePolicyInstallation{ResourceId: target.ResourceID, WorkId: work.WorkID,
		Revision: work.Revision, PlanHash: in.PlanHash})
}

func devicePolicyPreviewMessage(view etcd.DevicePolicyPreparationView, target, planHash string) *v1.DevicePolicyPreview {
	return &v1.DevicePolicyPreview{PreparationId: view.JobID, TargetResourceId: target, State: view.State,
		ExpiresAt: view.ExpiresAt, FailureCode: view.FailureCode, PlanHash: planHash}
}

func sanitizeControllerLogValue(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || !utf8.ValidString(value) || strings.ContainsFunc(value, unicode.IsControl) {
		return ""
	}
	if len(value) > 128 {
		return value[:128]
	}
	return value
}

func devicePolicySubjectScope(subject domain.RoleBindingSubject, namespaceID string) string {
	var parts []string
	if tenant := sanitizeControllerLogValue(subject.TenantID); tenant != "" {
		parts = append(parts, "tenant="+tenant)
	}
	if node := sanitizeControllerLogValue(subject.NodeID); node != "" {
		parts = append(parts, "node="+node)
	}
	if ns := sanitizeControllerLogValue(namespaceID); ns != "" {
		parts = append(parts, "namespace="+ns)
	}
	if subj := sanitizeControllerLogValue(subject.SubjectID); subj != "" {
		parts = append(parts, "subject="+subj)
	}
	if len(parts) == 0 {
		return "unknown"
	}
	return strings.Join(parts, "/")
}

func devicePolicyTargetScope(tenantID, targetResourceID string) string {
	var parts []string
	if tenant := sanitizeControllerLogValue(tenantID); tenant != "" {
		parts = append(parts, "tenant="+tenant)
	}
	if target := sanitizeControllerLogValue(targetResourceID); target != "" {
		parts = append(parts, "target="+target)
	}
	if len(parts) == 0 {
		return "unknown"
	}
	return strings.Join(parts, "/")
}

func devicePolicyRejectionReason(err error) string {
	if _, known := etcd.DevicePolicyConflictSource(err); known {
		return "target-occupied"
	}
	if diagnostic, ok := controller.CompilationRejectionDiagnostic(err); ok && diagnostic.Code != "" {
		return diagnostic.Code
	}
	switch {
	case errors.Is(err, controller.ErrInvalidRequest):
		return "invalid-request"
	case errors.Is(err, controller.ErrForbidden):
		return "forbidden"
	case errors.Is(err, controller.ErrIntentNotFound):
		return "intent-not-found"
	case errors.Is(err, etcd.ErrPreparationNotFound):
		return "preparation-not-found"
	case errors.Is(err, controller.ErrRevisionConflict):
		return "revision-conflict"
	case errors.Is(err, controller.ErrPlanConflict):
		return "plan-conflict"
	case errors.Is(err, controller.ErrAuthorizationChanged):
		return "authorization-changed"
	case errors.Is(err, controller.ErrIdempotencyConflict):
		return "idempotency-conflict"
	case errors.Is(err, etcd.ErrPreparationBusy):
		return "preparation-busy"
	case errors.Is(err, grantadmin.ErrConflict):
		return "grant-conflict"
	case errors.Is(err, controller.ErrPlanRejected):
		return "plan-rejected"
	case errors.Is(err, domain.ErrRoleBindingFacts):
		return "device-source-unverified"
	default:
		return "unavailable"
	}
}

func logDevicePolicyMappedError(ctx context.Context, action, scope, operationID string, mapped error, reason string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	code := "DEVICE_POLICY_UNAVAILABLE"
	if ke := kerrors.FromError(mapped); ke != nil && ke.Reason != "" {
		code = ke.Reason
	}
	slog.WarnContext(ctx, "device policy rejected",
		"action", action,
		"code", code,
		"reason", reason,
		"scope", scope,
		"operationId", sanitizeControllerLogValue(operationID),
	)
	return mapped
}

func devicePolicyRejection(ctx context.Context, action, scope, operationID string, err error) error {
	mapped := devicePolicyError(err)
	return logDevicePolicyMappedError(ctx, action, scope, operationID, mapped, devicePolicyRejectionReason(err))
}

func devicePolicyError(err error) error {
	if source, known := etcd.DevicePolicyConflictSource(err); known {
		return kerrors.Conflict("DEVICE_POLICY_TARGET_OCCUPIED", "The requested source already has native policy state").
			WithMetadata(map[string]string{"source": source.String()})
	}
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
		return kerrors.ServiceUnavailable("DEVICE_POLICY_UNAVAILABLE", "Device policy is temporarily unavailable")
	}
}
