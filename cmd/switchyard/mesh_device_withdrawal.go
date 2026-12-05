package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/netip"
	"reflect"
	"slices"

	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"github.com/google/uuid"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/inventory"
)

const meshDeviceWithdrawalPath = "/v1/topology-path:prepareWithdrawal"

type meshDeviceWithdrawal struct {
	addresses []netip.Addr
	terminals map[compiler.RouteScope][]domain.MeshDeviceSource
	remaining uint32
}

func describeMeshDeviceWithdrawal(pins []compiler.MeshPathPin, scope domain.NodeRecoveryScope, subject domain.RoleBindingSubject) (meshDeviceWithdrawal, bool) {
	retainedScopes := map[compiler.RouteScope]bool{}
	type device struct {
		origin  compiler.RouteScope
		ingress string
		subject string
	}
	others := map[device]bool{}
	var removed []compiler.MeshPathPin
	var retained []compiler.MeshPathPin
	origin := compiler.RouteScope{NodeID: scope.NodeID, NamespaceID: scope.NamespaceID}
	for _, pin := range pins {
		if len(pin.Forward) == 0 || len(pin.Return) == 0 {
			return meshDeviceWithdrawal{}, false
		}
		key := device{pin.Forward[0], pin.OriginIngressPointID, pin.SubjectID}
		if key == (device{origin, subject.IngressPointID, subject.SubjectID}) {
			removed = append(removed, pin)
			continue
		}
		others[key] = true
		retained = append(retained, pin)
		for _, node := range pin.Forward {
			retainedScopes[node] = true
		}
		for _, node := range pin.Return {
			retainedScopes[node] = true
		}
	}
	result := meshDeviceWithdrawal{remaining: uint32(len(others)), terminals: make(map[compiler.RouteScope][]domain.MeshDeviceSource)}
	for _, pin := range removed {
		if len(pin.Forward) < 2 || len(pin.Return) < 2 || pin.Terminal != compiler.RoutePlatformOpenWrt || !pin.PreparedPFOrigin.Valid() {
			return result, false
		}
		terminal := pin.Forward[len(pin.Forward)-1]
		if len(retained) != 0 && (!slices.ContainsFunc(retained, func(other compiler.MeshPathPin) bool {
			return other.Forward[0] == origin && other.PreparedPFOrigin.Valid()
		}) || !slices.ContainsFunc(retained, func(other compiler.MeshPathPin) bool {
			return other.Terminal == compiler.RoutePlatformOpenWrt && other.Forward[len(other.Forward)-1] == terminal
		}) || slices.ContainsFunc(retained, func(other compiler.MeshPathPin) bool { return other.Source == pin.Source })) {
			return result, false
		}
		for _, node := range pin.Forward {
			if len(retained) != 0 && !retainedScopes[node] {
				return result, false
			}
		}
		for _, node := range pin.Return {
			if len(retained) != 0 && !retainedScopes[node] {
				return result, false
			}
		}
		if !slices.Contains(result.addresses, pin.Source) {
			result.addresses = append(result.addresses, pin.Source)
		}
		source := domain.MeshDeviceSource{SubjectID: subject.SubjectID, Address: pin.Source}
		if !slices.Contains(result.terminals[terminal], source) {
			result.terminals[terminal] = append(result.terminals[terminal], source)
		}
	}
	return result, len(removed) != 0
}

func prepareMeshDeviceWithdrawal(ctx khttp.Context, auth inventory.Authenticator, catalogs inventoryCatalogQuery) error {
	ctx.Response().Header().Set("Cache-Control", "no-store")
	ctx.Response().Header().Set("Referrer-Policy", "no-referrer")
	var input v1.PrepareMeshDeviceWithdrawalRequest
	if err := bindPolicyPackageHTTP(ctx, &input, 8<<10); err != nil {
		return err
	}
	subject := deviceSubject(input.Subject)
	tenant, resource := subject.TenantID, input.ResourceId
	operation, err := uuid.Parse(input.OperationId)
	if err != nil || operation == uuid.Nil || operation.String() != input.OperationId || !subject.Valid() ||
		!domain.ValidPolicyPackageScope(tenant, resource) || input.GetExpectedRevision() == 0 {
		return topologyPathError(controller.ErrInvalidRequest)
	}
	actor, err := tenantMemberActor(ctx, auth)
	if err != nil {
		return err
	}
	writeGrant, err := catalogs.authorizer.AuthorizeCommit(ctx, actor, tenant, resource)
	if err != nil {
		return topologyPathError(err)
	}
	fence, err := observedTopologyFence(writeGrant, actor, tenant, resource, controller.CommitIntentOperation)
	if err != nil {
		return topologyPathError(err)
	}
	readGrant, err := catalogs.authorizer.AuthorizeIntentRead(ctx, actor, tenant, resource)
	if err != nil {
		return topologyPathError(err)
	}
	readFence, err := observedTopologyFence(readGrant, actor, tenant, resource, controller.IntentReadOperation)
	if err != nil || readFence != fence {
		return topologyPathError(controller.ErrAuthorizationChanged)
	}
	request := controller.AtomicCommit{TenantID: tenant, ResourceID: resource, ActorID: actor,
		ExpectedRevision: input.GetExpectedRevision(), AuthorizationFence: fence}
	work, err := catalogs.store.PreviouslyWithdrawnMeshRole(ctx, request, subject)
	if err != nil {
		return topologyPathError(err)
	}
	if work != "" {
		return ctx.Result(http.StatusOK, &v1.ObservedTopologyPathPreparation{
			Path: &v1.ObservedTopologyPath{State: "withdrawn", Reason: compiler.MeshRetiredRole}, RetirementWorkId: work,
		})
	}
	role, err := readObservedTopologyRole(ctx, catalogs, actor, tenant, subject.SubjectID, fence)
	if err != nil {
		return topologyPathError(err)
	}
	if role == nil || role.Discovery == nil || role.NodeID != subject.NodeID || role.IngressPointID != subject.IngressPointID {
		return topologyPathError(controller.ErrIntentNotFound)
	}
	release, err := catalogs.store.ReadDeviceMeshRelease(ctx, request)
	if err != nil {
		return topologyPathError(err)
	}
	scope := domain.NodeRecoveryScope{TenantID: tenant, NodeID: subject.NodeID, NamespaceID: role.Discovery.NamespaceID}
	withdrawal, ok := describeMeshDeviceWithdrawal(release.Paths, scope, subject)
	if !ok {
		return topologyPathError(meshWithdrawalUnavailable())
	}
	current, found, err := catalogs.store.LookupCurrentIntent(ctx, controller.AtomicIntentRead{TenantID: tenant, ResourceID: resource, AuthorizationFence: fence})
	if err != nil {
		return topologyPathError(err)
	}
	if !found || current.Revision != request.ExpectedRevision {
		return topologyPathError(controller.ErrRevisionConflict)
	}
	candidate, err := compiler.WithdrawMeshDeviceIntent(current.Content, withdrawal.addresses)
	if err != nil {
		return topologyPathError(meshWithdrawalUnavailable())
	}
	return prepareMeshWithdrawalPaths(ctx, catalogs, request, input.OperationId, subject, scope, withdrawal, candidate)
}

func prepareMeshWithdrawalPaths(ctx khttp.Context, catalogs inventoryCatalogQuery, req controller.AtomicCommit, operation string,
	subject domain.RoleBindingSubject, scope domain.NodeRecoveryScope, withdrawal meshDeviceWithdrawal, candidate []byte,
) error {
	if withdrawal.remaining == 0 {
		generation, err := catalogs.store.PrepareMeshRetirement(ctx, req)
		var needed *etcd.MeshRetirementPreparationNeeded
		if errors.As(err, &needed) {
			job, err := catalogs.store.StartMeshRetirementPreparation(ctx, req, operation, *needed)
			waiting := "terminal-preparation-pending"
			if needed.Platform == domain.NodeEnrollmentOPNsense {
				waiting = "ingress-preparation-pending"
			}
			return writeTopologyNativePreparation(ctx, &v1.ObservedTopologyPath{}, job, err, waiting)
		}
		if err != nil {
			return topologyPathError(err)
		}
		return writeMeshWithdrawalPreview(ctx, generation, candidate)
	}
	published, err := catalogs.store.PublishedMeshPaths(ctx, req)
	if err != nil {
		return topologyPathError(err)
	}
	var graph []compiler.WireGuardTopologyNode
	var paths []compiler.MeshRouteInput
	var pfSources []domain.MeshDeviceSource
	for _, address := range withdrawal.addresses {
		pfSources = append(pfSources, domain.MeshDeviceSource{SubjectID: domain.RoleBindingResourceID(subject), Address: address})
	}
	for _, previous := range published {
		path := previous.Request
		if path.Origin.Scope == scope && path.SubjectID == subject.SubjectID && previous.OriginIngressPointID == subject.IngressPointID {
			continue
		}
		query, ok := retainedTopologyQuery(previous)
		if !ok {
			return topologyPathError(meshWithdrawalUnavailable())
		}
		proof := compiler.MeshRouteInput{BaseRevision: req.ExpectedRevision, Request: path}
		finding, err := observedTopologyPathWithProof(ctx, catalogs, req.ActorID, query, path.Class, &req.AuthorizationFence, &proof, &graph)
		if err != nil {
			return topologyPathError(err)
		}
		if proof.Request.Origin.Scope == scope {
			proof.WithdrawPF, proof.PendingPF = pfSources, nil
		}
		exit := compiler.RouteScope{NodeID: proof.Request.Exit.Scope.NodeID, NamespaceID: proof.Request.Exit.Scope.NamespaceID}
		proof.WithdrawOpenWrt = withdrawal.terminals[exit]
		if finding.State == "preparable" {
			cause := etcd.ErrMeshOpenWrtPreparationRequired
			if proof.PendingOpenWrt == nil {
				proof.ProposedPFOrigin = true
				cause = etcd.ErrMeshPFPreparationRequired
			}
			return startTopologyPathPreparation(ctx, catalogs, req, operation, finding, etcd.MeshPathPreparationNeeded{Path: proof, Cause: cause})
		}
		if (finding.State != "observed" && finding.State != "proposed") || !reflect.DeepEqual(proof.Request.Previous, path.Previous) {
			return topologyPathError(controller.RejectCompilation(compiler.CompileDiagnostic{Code: "unreachable-path",
				Field: "capabilities.publishedPath", NodeID: path.Origin.Scope.NodeID}))
		}
		proof.ReplaceMeshPaths = len(paths) == 0
		paths = append(paths, proof)
	}
	generation, err := catalogs.store.PrepareMeshCompilationInputs(ctx, req, paths...)
	var needed *etcd.MeshPathPreparationNeeded
	if errors.As(err, &needed) {
		return startTopologyPathPreparation(ctx, catalogs, req, operation, &v1.ObservedTopologyPath{}, *needed)
	}
	if err != nil {
		return topologyPathError(err)
	}
	return writeMeshWithdrawalPreview(ctx, generation, candidate)
}

func writeMeshWithdrawalPreview(ctx khttp.Context, generation uint64, candidate []byte) error {
	digest := sha256.Sum256(candidate)
	return ctx.Result(http.StatusOK, &v1.ObservedTopologyPathPreparation{Path: &v1.ObservedTopologyPath{State: "proposed"}, InputGeneration: generation,
		Candidate: base64.StdEncoding.EncodeToString(candidate), CandidateDigest: hex.EncodeToString(digest[:])})
}

func meshWithdrawalUnavailable() error {
	return controller.RejectCompilation(compiler.CompileDiagnostic{Code: "mesh-device-withdrawal-unavailable"})
}
