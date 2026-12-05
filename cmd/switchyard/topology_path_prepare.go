package main

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"strconv"
	"time"

	kerrors "github.com/go-kratos/kratos/v2/errors"
	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"github.com/google/uuid"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/browserwrite"
	"switchyard/internal/service/inventory"
	"switchyard/internal/service/planerror"
)

const topologyPathPrepare = "/v1/topology-path:prepare"

var meshReplacementDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

func attachTopologyPathPreparation(server *khttp.Server, origin string, auth inventory.Authenticator, catalogs inventoryCatalogQuery, admission identityAdmission) error {
	write := khttp.NewServer(khttp.Timeout(15 * time.Second))
	write.Route("/").POST(meshDeviceWithdrawalPath, func(ctx khttp.Context) error {
		return prepareMeshDeviceWithdrawal(ctx, auth, catalogs)
	})
	write.Route("/").POST(topologyPathPrepare, func(ctx khttp.Context) error {
		ctx.Response().Header().Set("Cache-Control", "no-store")
		ctx.Response().Header().Set("Referrer-Policy", "no-referrer")
		input, packet, err := readTopologyPreparationBody(ctx.Response(), ctx.Request())
		if err != nil {
			return topologyPathError(err)
		}
		actor, err := tenantMemberActor(ctx, auth)
		if err != nil {
			return err
		}
		tenant, resource := input.Path.TenantId, input.ResourceId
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
		if err != nil || fence != readFence {
			return topologyPathError(controller.ErrAuthorizationChanged)
		}
		request := controller.AtomicCommit{TenantID: tenant, ResourceID: resource, ActorID: actor,
			ExpectedRevision: input.GetExpectedRevision(), AuthorizationFence: fence}
		previous, err := catalogs.store.PreviousMeshChoice(ctx, request, input.Path.SubjectId, input.Path.EgressId, packet)
		if err != nil {
			return topologyPathError(err)
		}
		proof := compiler.MeshRouteInput{BaseRevision: input.GetExpectedRevision(), Request: compiler.ObservedTopologyRequest{Previous: previous}}
		var graph []compiler.WireGuardTopologyNode
		path, err := observedTopologyPathWithProof(ctx, catalogs, actor, input.Path, packet, &fence, &proof, &graph)
		if err != nil {
			if errors.Is(err, controller.ErrForbidden) {
				retired, readErr := catalogs.store.PublishedRetiredMeshRole(ctx, request, input.Path.SubjectId)
				if readErr == nil && retired {
					return topologyPathError(controller.RejectCompilation(compiler.CompileDiagnostic{
						Code: compiler.MeshRetiredRole, Field: "capabilities.selectedPath",
					}))
				}
			}
			return topologyPathError(err)
		}
		var published []compiler.MeshRouteInput
		if path.State == "observed" || path.State == "proposed" || path.State == "preparable" {
			published, proof.Rebind, err = catalogs.store.PrepareMeshPathSelection(ctx, request, proof, input.ReplacePathSha256)
			if err != nil {
				return topologyPathError(err)
			}
		}
		operation := input.GetOperationId()
		if operation == "" {
			operation = uuid.NewString()
		}
		switch path.State {
		case "observed", "proposed":
			retained, wait, err := refreshPublishedTopologyPaths(ctx, catalogs, request, proof, published, &graph)
			if err != nil {
				return topologyPathError(err)
			}
			if wait != nil {
				return startTopologyPathPreparation(ctx, catalogs, request, operation, path, *wait)
			}
			generation, err := catalogs.store.PrepareMeshCompilationInputs(ctx, request, append([]compiler.MeshRouteInput{proof}, retained...)...)
			if err == nil {
				return ctx.Result(http.StatusOK, &v1.ObservedTopologyPathPreparation{Path: path, InputGeneration: generation})
			}
			var needed *etcd.MeshPathPreparationNeeded
			if errors.As(err, &needed) {
				// A shared node prepares one combined candidate. Keep the
				// selected class when a retained class needs a newer report
				// from the same operation.
				switch {
				case errors.Is(needed.Cause, etcd.ErrMeshOpenWrtPreparationRequired) &&
					needed.Path.Request.Exit.Scope == proof.Request.Exit.Scope && proof.PendingOpenWrt != nil:
					needed.Path = proof
				case errors.Is(needed.Cause, etcd.ErrMeshPFPreparationRequired) &&
					needed.Path.Request.Origin.Scope == proof.Request.Origin.Scope && proof.PendingPF != nil:
					needed.Path = proof
				}
				return startTopologyPathPreparation(ctx, catalogs, request, operation, path, *needed)
			}
			return topologyPathError(err)
		case "preparable":
			cause := etcd.ErrMeshOpenWrtPreparationRequired
			if proof.PendingOpenWrt == nil {
				cause = etcd.ErrMeshPFPreparationRequired
			}
			return startTopologyPathPreparation(ctx, catalogs, request, operation, path, etcd.MeshPathPreparationNeeded{Path: proof, Cause: cause})
		default:
			return topologyPathError(controller.RejectCompilation(compiler.CompileDiagnostic{Code: "unreachable-path",
				Field: "capabilities.selectedPath", Details: path.Reason}))
		}
	})
	guard, err := browserwrite.NewRestricted(origin, admission.guard(write))
	if err != nil {
		return err
	}
	server.Handle(topologyPathPrepare, guard)
	server.Handle(meshDeviceWithdrawalPath, guard)
	return nil
}

func startTopologyPathPreparation(ctx khttp.Context, catalogs inventoryCatalogQuery, request controller.AtomicCommit, operation string,
	path *v1.ObservedTopologyPath, needed etcd.MeshPathPreparationNeeded,
) error {
	if errors.Is(needed.Cause, etcd.ErrMeshPFPreparationRequired) {
		job, err := catalogs.store.StartOPNsenseMeshPreparation(ctx, request, operation, needed.Path)
		return writeTopologyNativePreparation(ctx, path, job, err, "ingress-preparation-pending")
	}
	if needed.Path.PendingOpenWrt == nil {
		return topologyPathError(controller.RejectCompilation(compiler.CompileDiagnostic{Code: "native-preparation-required",
			Field: "capabilities.openWrt.ingress", NodeID: needed.Path.Request.Exit.Scope.NodeID,
			Details: "the existing path cannot supply the terminal ingress configuration"}))
	}
	job, err := catalogs.store.StartOpenWrtMeshPreparation(ctx, request, operation, needed.Path)
	if err == nil && job.State == "failed" && job.FailureCode == domain.PolicyPreparationOpenWrtSourceOccupied {
		return planerror.Rejected(controller.RejectCompilation(compiler.CompileDiagnostic{
			Code: domain.PolicyPreparationOpenWrtSourceOccupied, NodeID: job.NodeID, Field: "source." + needed.Path.Request.SubjectID,
		}))
	}
	return writeTopologyNativePreparation(ctx, path, job, err, "terminal-preparation-pending")
}

func refreshPublishedTopologyPaths(ctx khttp.Context, catalogs inventoryCatalogQuery, scope controller.AtomicCommit, selected compiler.MeshRouteInput,
	published []compiler.MeshRouteInput, graph *[]compiler.WireGuardTopologyNode,
) ([]compiler.MeshRouteInput, *etcd.MeshPathPreparationNeeded, error) {
	var paths []compiler.MeshRouteInput
	for _, previous := range published {
		request := previous.Request
		if request.SubjectID == selected.Request.SubjectID && reflect.DeepEqual(request.Class, selected.Request.Class) {
			continue
		}
		query, ok := retainedTopologyQuery(previous)
		if !ok {
			return nil, nil, controller.RejectCompilation(compiler.CompileDiagnostic{Code: "unsupported-capability",
				Field: "capabilities.publishedPath", Details: "only registered exits and exact protocol classes can be refreshed"})
		}
		fresh := compiler.MeshRouteInput{BaseRevision: scope.ExpectedRevision, Request: request}
		path, err := observedTopologyPathWithProof(ctx, catalogs, scope.ActorID, query, request.Class, &scope.AuthorizationFence, &fresh, graph)
		if err != nil {
			return nil, nil, err
		}
		switch path.State {
		case "observed", "proposed":
			paths = append(paths, fresh)
		case "preparable":
			// A shared terminal must recheck its full candidate. Starting
			// from the selected class preserves that class during retries.
			if fresh.PendingOpenWrt != nil {
				if selected.PendingOpenWrt != nil && selected.Request.Exit.Scope == fresh.Request.Exit.Scope {
					fresh = selected
				}
				return nil, &etcd.MeshPathPreparationNeeded{Path: fresh, Cause: etcd.ErrMeshOpenWrtPreparationRequired}, nil
			}
			if fresh.PendingPF != nil {
				// This class is being retained from the current release.
				// Refresh the installed program before considering a
				// different first hop inferred from incomplete reports.
				fresh.PendingPF = nil
				fresh.ProposedPFOrigin = true
				return nil, &etcd.MeshPathPreparationNeeded{Path: fresh, Cause: etcd.ErrMeshPFPreparationRequired}, nil
			}
			fallthrough
		default:
			return nil, nil, controller.RejectCompilation(compiler.CompileDiagnostic{Code: "unreachable-path",
				Field: "capabilities.mesh", NodeID: request.Origin.Scope.NodeID, Details: "a previously published path could not be rechecked"})
		}
	}
	return paths, nil, nil
}

func retainedTopologyQuery(previous compiler.MeshRouteInput) (*v1.GetObservedTopologyPathRequest, bool) {
	request := previous.Request
	if len(request.Class.Protocols) != 1 || !domain.IsRegisteredEgressID(previous.EgressID) {
		return nil, false
	}
	query := &v1.GetObservedTopologyPathRequest{TenantId: request.TenantID, EgressId: previous.EgressID, SubjectId: request.SubjectID,
		Source: request.Class.Source.First.String(), Destination: request.Class.Destination.First.String(),
		Protocol: new(uint32(request.Class.Protocols[0])), PacketLength: &request.PacketLength}
	if request.Class.Ports != nil {
		query.DestinationPort = new(uint32(request.Class.Ports.First))
	}
	return query, true
}

func writeTopologyNativePreparation(ctx khttp.Context, path *v1.ObservedTopologyPath, job etcd.PolicyPreparationView, err error, waiting string) error {
	if errors.Is(err, etcd.ErrDevicePolicyTargetOccupied) {
		return planerror.Rejected(controller.RejectCompilation(compiler.CompileDiagnostic{Code: controller.PlanDiagnosticMeshTargetInUse}))
	}
	if err != nil {
		return topologyPathError(err)
	}
	if job.State == "expired" {
		return kerrors.New(http.StatusGatewayTimeout, "TOPOLOGY_PREPARATION_EXPIRED", "The node did not report in time")
	}
	if job.State == "failed" {
		if job.FailureCode == domain.PolicyPreparationOpenWrtForwarding {
			return planerror.Rejected(controller.RejectCompilation(compiler.CompileDiagnostic{Code: domain.PolicyPreparationOpenWrtForwarding}))
		}
		if suffixes, missing := domain.ResolverForwardingMissingSuffixes(job.FailureCode); missing {
			return kerrors.New(http.StatusPreconditionFailed, "PLAN_REJECTED", "Check the native Unbound forwarding configuration").
				WithMetadata(map[string]string{"compileCode": domain.PolicyPreparationResolverForwarding, "missingSuffixes": suffixes})
		}
		if job.FailureSummary != "" {
			return kerrors.New(http.StatusPreconditionFailed, "PLAN_REJECTED", "The OpenWrt exit did not pass native preparation").
				WithMetadata(map[string]string{"compileCode": "native-preparation-required", "compileNodeId": job.NodeID,
					"nativeCode": job.FailureCode, "nativeSummary": job.FailureSummary})
		}
		return topologyPathError(controller.RejectCompilation(compiler.CompileDiagnostic{Code: "native-preparation-required",
			Field: "capabilities.nativePreparation", NodeID: job.NodeID, Details: job.FailureCode}))
	}
	path.State, path.Reason, path.VerifiedUntil = "preparing", waiting, job.ExpiresAt
	return ctx.Result(http.StatusOK, &v1.ObservedTopologyPathPreparation{Path: path})
}

func readTopologyPreparationBody(response http.ResponseWriter, req *http.Request) (*v1.PrepareObservedTopologyPathRequest, compiler.PacketClass, error) {
	const limit = 8192
	var empty compiler.PacketClass
	invalid := func() (*v1.PrepareObservedTopologyPathRequest, compiler.PacketClass, error) {
		return nil, empty, controller.ErrInvalidRequest
	}
	media, _, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || req.Header.Get("Content-Encoding") != "" || req.Body == nil ||
		req.ContentLength > limit || req.URL.ForceQuery || req.URL.RawQuery != "" {
		return invalid()
	}
	control := http.NewResponseController(response)
	if control.SetReadDeadline(time.Now().Add(5*time.Second)) != nil {
		return invalid()
	}
	defer func() { _ = control.SetReadDeadline(time.Time{}) }()
	raw, err := io.ReadAll(io.LimitReader(req.Body, limit+1))
	var fields map[string]json.RawMessage
	var revision string
	var input v1.PrepareObservedTopologyPathRequest
	if err != nil || len(raw) > limit || json.Unmarshal(raw, &fields) != nil || len(fields) < 3 || len(fields) > 5 ||
		json.Unmarshal(fields["expectedRevision"], &revision) != nil || protojson.Unmarshal(raw, &input) != nil ||
		strconv.FormatUint(input.GetExpectedRevision(), 10) != revision || input.ExpectedRevision == nil ||
		input.Path == nil || input.Path.Protocol == nil || input.Path.PacketLength == nil || input.ResourceId == "" ||
		len(input.ResourceId) > 256 || len(fields["resourceId"]) == 0 || len(fields["path"]) == 0 {
		return invalid()
	}
	for key := range fields {
		switch key {
		case "expectedRevision", "resourceId", "path", "operationId", "replacePathSha256":
		default:
			return invalid()
		}
	}
	if fields["operationId"] != nil {
		id, err := uuid.Parse(input.GetOperationId())
		if len(fields["operationId"]) == 0 || err != nil || id == uuid.Nil || id.String() != input.GetOperationId() {
			return invalid()
		}
	}
	if fields["replacePathSha256"] != nil && (input.GetExpectedRevision() == 0 || !meshReplacementDigest.MatchString(input.ReplacePathSha256)) {
		return invalid()
	}
	path := input.Path
	values := url.Values{"tenantId": {path.TenantId}, "subjectId": {path.SubjectId}, "egressId": {path.EgressId},
		"source": {path.Source}, "destination": {path.Destination}, "protocol": {strconv.FormatUint(uint64(path.GetProtocol()), 10)},
		"packetLength": {strconv.FormatUint(uint64(path.GetPacketLength()), 10)}}
	if path.DestinationPort != nil {
		values.Set("destinationPort", strconv.FormatUint(uint64(path.GetDestinationPort()), 10))
	}
	normalized, packet, err := parseTopologyPathValues(values)
	if err != nil {
		return nil, empty, err
	}
	input.Path = normalized
	return &input, packet, nil
}

func observedMeshReports(plan compiler.ObservedTopologyPlan, nodes []compiler.WireGuardTopologyNode) []compiler.MeshNativeReports {
	interfaces := make(map[domain.NodeRecoveryScope]map[string]bool)
	add := func(scopes []domain.NodeRecoveryScope, states []domain.ForwardingState, selections []domain.ForwardingSelection, exit string) {
		for i, scope := range scopes {
			if interfaces[scope] == nil {
				interfaces[scope] = make(map[string]bool)
			}
			interfaces[scope][states[i].IngressInterfaceID] = true
			if i < len(selections) {
				interfaces[scope][selections[i].OutgoingInterfaceID] = true
			} else {
				interfaces[scope][exit] = true
			}
		}
	}
	add(plan.ForwardScopes, plan.Witness.Trace.Forward.States, plan.Choice.Forward, plan.ForwardExit.OutgoingID)
	add(plan.ReturnScopes, plan.Witness.Trace.Return.States, plan.Choice.Return, plan.ReturnExit.OutgoingID)
	return observedMeshInterfaceReports(nodes, interfaces)
}

func observedMeshInterfaceReports(nodes []compiler.WireGuardTopologyNode, interfaces map[domain.NodeRecoveryScope]map[string]bool) []compiler.MeshNativeReports {
	var reports []compiler.MeshNativeReports
	for _, node := range nodes {
		wanted := interfaces[node.Signer.Scope]
		if len(wanted) == 0 {
			continue
		}
		report := compiler.MeshNativeReports{Signer: node.Signer, AuthorityEpoch: node.Catalog.AuthorityEpoch,
			AuthorityGeneration: node.Catalog.AuthorityGeneration, InterfaceIdentities: make(map[string]domain.InventoryInterfaceIdentityView)}
		for _, view := range node.Catalog.Observations {
			if view.Freshness != domain.InventoryFresh || view.LastObservation == nil {
				continue
			}
			observation := view.LastObservation.Observation
			used := false
			for _, iface := range observation.Snapshot.Interfaces {
				if !wanted[iface.InterfaceID] {
					continue
				}
				ref := domain.InventoryInterfaceReference{Scope: observation.Scope, Source: observation.Source, InterfaceID: iface.InterfaceID}
				identity := node.Catalog.InterfaceIdentities[ref.Digest()]
				if identity.State == domain.InventoryIdentityConfirmed {
					report.InterfaceIdentities[ref.Digest()] = identity
					used = true
				}
			}
			if used {
				report.Observations = append(report.Observations, view)
			}
		}
		reports = append(reports, report)
	}
	return reports
}
