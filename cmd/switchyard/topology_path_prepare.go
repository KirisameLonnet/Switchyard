package main

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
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

func attachTopologyPathPreparation(server *khttp.Server, origin string, auth inventory.Authenticator, catalogs inventoryCatalogQuery, admission identityAdmission) error {
	write := khttp.NewServer(khttp.Timeout(15 * time.Second))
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
		path, err := observedTopologyPathWithProof(ctx, catalogs, actor, input.Path, packet, &fence, &proof)
		if err != nil {
			return topologyPathError(err)
		}
		operation := input.GetOperationId()
		if operation == "" {
			operation = uuid.NewString()
		}
		switch path.State {
		case "observed", "proposed":
			generation, err := catalogs.store.PrepareMeshCompilationInputs(ctx, request, proof)
			if err == nil {
				return ctx.Result(http.StatusOK, &v1.ObservedTopologyPathPreparation{Path: path, InputGeneration: generation})
			}
			if errors.Is(err, etcd.ErrMeshPFPreparationRequired) {
				job, err := catalogs.store.StartOPNsenseMeshPreparation(ctx, request, operation, proof)
				return writeTopologyNativePreparation(ctx, path, job, err, "ingress-preparation-pending")
			}
			if !errors.Is(err, etcd.ErrMeshOpenWrtPreparationRequired) || proof.PendingOpenWrt == nil {
				return topologyPathError(err)
			}
			job, err := catalogs.store.StartOpenWrtMeshPreparation(ctx, request, operation, proof)
			return writeTopologyNativePreparation(ctx, path, job, err, "terminal-preparation-pending")
		case "preparable":
			if proof.PendingPF != nil {
				job, err := catalogs.store.StartOPNsenseMeshPreparation(ctx, request, operation, proof)
				return writeTopologyNativePreparation(ctx, path, job, err, "ingress-preparation-pending")
			}
			job, err := catalogs.store.StartOpenWrtMeshPreparation(ctx, request, operation, proof)
			return writeTopologyNativePreparation(ctx, path, job, err, "terminal-preparation-pending")
		default:
			return topologyPathError(controller.ErrPlanRejected)
		}
	})
	guard, err := browserwrite.NewRestricted(origin, admission.guard(write))
	if err != nil {
		return err
	}
	server.Handle(topologyPathPrepare, guard)
	return nil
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
		return topologyPathError(controller.ErrPlanRejected)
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
	if err != nil || len(raw) > limit || json.Unmarshal(raw, &fields) != nil || len(fields) < 3 || len(fields) > 4 ||
		json.Unmarshal(fields["expectedRevision"], &revision) != nil || protojson.Unmarshal(raw, &input) != nil ||
		strconv.FormatUint(input.GetExpectedRevision(), 10) != revision || input.ExpectedRevision == nil ||
		input.Path == nil || input.Path.Protocol == nil || input.Path.PacketLength == nil || input.ResourceId == "" ||
		len(input.ResourceId) > 256 || len(fields["resourceId"]) == 0 || len(fields["path"]) == 0 {
		return invalid()
	}
	if len(fields) == 4 {
		id, err := uuid.Parse(input.GetOperationId())
		if len(fields["operationId"]) == 0 || err != nil || id == uuid.Nil || id.String() != input.GetOperationId() {
			return invalid()
		}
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
