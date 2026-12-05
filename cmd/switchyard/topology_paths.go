package main

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	kerrors "github.com/go-kratos/kratos/v2/errors"
	khttp "github.com/go-kratos/kratos/v2/transport/http"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/inventory"
	"switchyard/internal/service/planerror"
)

func attachTopologyPaths(server *khttp.Server, auth inventory.Authenticator, catalogs inventoryCatalogQuery) {
	server.Route("/").GET("/v1/topology-path", func(ctx khttp.Context) error {
		ctx.Response().Header().Set("Cache-Control", "no-store")
		ctx.Response().Header().Set("Referrer-Policy", "no-referrer")
		query, packet, err := readTopologyPathQuery(ctx.Request())
		if err != nil {
			return kerrors.BadRequest("INVALID_PATH_REQUEST", "A registered device, exit and exact packet selection are required")
		}
		actor, err := tenantMemberActor(ctx, auth)
		if err != nil {
			return err
		}
		result, err := readObservedTopologyPath(ctx, catalogs, actor, query, packet)
		if err != nil {
			return topologyPathError(err)
		}
		return ctx.Result(http.StatusOK, result)
	})
}

func readTopologyPathQuery(req *http.Request) (*v1.GetObservedTopologyPathRequest, compiler.PacketClass, error) {
	var empty compiler.PacketClass
	if req.ContentLength != 0 || len(req.TransferEncoding) != 0 || len(req.URL.RawQuery) > 4096 {
		return nil, empty, controller.ErrInvalidRequest
	}
	values, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil {
		return nil, empty, controller.ErrInvalidRequest
	}
	return parseTopologyPathValues(values)
}

func parseTopologyPathValues(values url.Values) (*v1.GetObservedTopologyPathRequest, compiler.PacketClass, error) {
	var empty compiler.PacketClass
	keys := []string{"tenantId", "subjectId", "egressId", "source", "destination", "protocol", "packetLength"}
	for _, key := range keys {
		if len(values[key]) != 1 || values.Get(key) == "" {
			return nil, empty, controller.ErrInvalidRequest
		}
	}
	source, sourceErr := netip.ParseAddr(values.Get("source"))
	dest, destErr := netip.ParseAddr(values.Get("destination"))
	protocol, protocolErr := strconv.ParseUint(values.Get("protocol"), 10, 8)
	length, lengthErr := strconv.ParseUint(values.Get("packetLength"), 10, 16)
	nodes := domain.InventoryCatalogQuery{Kind: domain.InventoryCatalogNodes, TenantID: values.Get("tenantId")}
	minimum := uint64(20)
	if source.Is6() {
		minimum = 1280
	}
	if sourceErr != nil || destErr != nil || !source.IsGlobalUnicast() || !dest.IsGlobalUnicast() || source.Zone() != "" || dest.Zone() != "" ||
		source.Is4In6() || dest.Is4In6() || source.BitLen() != dest.BitLen() || source == dest || protocolErr != nil || lengthErr != nil ||
		length < minimum || !nodes.Valid() || len(values.Get("subjectId")) > 256 || strings.TrimSpace(values.Get("subjectId")) != values.Get("subjectId") ||
		strings.ContainsFunc(values.Get("subjectId"), unicode.IsControl) || !domain.IsRegisteredEgressID(values.Get("egressId")) {
		return nil, empty, controller.ErrInvalidRequest
	}
	protoValue, packetLength := uint32(protocol), uint32(length)
	query := &v1.GetObservedTopologyPathRequest{TenantId: nodes.TenantID, SubjectId: values.Get("subjectId"), EgressId: values.Get("egressId"),
		Source: source.String(), Destination: dest.String(), Protocol: &protoValue, PacketLength: &packetLength}
	packet := compiler.PacketClass{Source: compiler.AddressClass{First: source, Last: source},
		Destination: compiler.AddressClass{First: dest, Last: dest}, Protocols: []uint16{uint16(protocol)}}
	if protocol == 6 || protocol == 17 || protocol == 132 {
		port, err := strconv.ParseUint(values.Get("destinationPort"), 10, 16)
		if err != nil || len(values) != len(keys)+1 || len(values["destinationPort"]) != 1 {
			return nil, empty, controller.ErrInvalidRequest
		}
		portValue := uint32(port)
		query.DestinationPort = &portValue
		packet.Ports = &domain.PortRange{First: uint16(port), Last: uint16(port)}
	} else if len(values) != len(keys) {
		return nil, empty, controller.ErrInvalidRequest
	}
	return query, packet, nil
}

func readObservedTopologyPath(ctx context.Context, q inventoryCatalogQuery, actor string,
	query *v1.GetObservedTopologyPathRequest, packet compiler.PacketClass,
) (*v1.ObservedTopologyPath, error) {
	return observedTopologyPathWithProof(ctx, q, actor, query, packet, nil, nil, nil)
}

func observedTopologyPathWithProof(ctx context.Context, q inventoryCatalogQuery, actor string,
	query *v1.GetObservedTopologyPathRequest, packet compiler.PacketClass, expected *domain.AuthFencePreconditions, proof *compiler.MeshRouteInput,
	graph *[]compiler.WireGuardTopologyNode,
) (*v1.ObservedTopologyPath, error) {
	tenant := query.GetTenantId()
	subject := query.GetSubjectId()
	resource := domain.EgressTargetResourceID(tenant, query.GetEgressId())
	grant, err := q.authorizer.AuthorizeIntentRead(ctx, actor, tenant, resource)
	if err != nil {
		return nil, err
	}
	fence, err := observedTopologyFence(grant, actor, tenant, resource, controller.IntentReadOperation)
	if err != nil {
		return nil, err
	}
	if expected != nil && *expected != fence {
		return nil, controller.ErrAuthorizationChanged
	}
	role, err := readObservedTopologyRole(ctx, q, actor, tenant, subject, fence)
	if err != nil {
		return nil, err
	}
	if role == nil {
		return nil, controller.ErrIntentNotFound
	}
	egress, found, err := q.store.LookupEgressRegistration(ctx, controller.AtomicIntentRead{TenantID: tenant, ResourceID: resource, AuthorizationFence: fence}, nil)
	if err != nil {
		return nil, err
	}
	if !found || egress.Archived {
		return nil, controller.ErrIntentNotFound
	}
	unavailable := func(reason string) (*v1.ObservedTopologyPath, error) {
		return &v1.ObservedTopologyPath{State: "unavailable", Reason: reason}, nil
	}
	if role.Discovery == nil {
		return unavailable("source-identity-unverified")
	}
	exit := egress.Evidence.Selection.Interface
	if (exit.Source.Kind != domain.InventoryLinuxNetlink && exit.Source.Kind != domain.InventoryOpenWrtNetifd) ||
		(role.Discovery.Source.Kind != domain.InventoryLinuxNetlink && role.Discovery.Source.Kind != domain.InventoryOPNsenseConfigd) {
		return unavailable("native-observation-unavailable")
	}
	var nodes []compiler.WireGuardTopologyNode
	if graph != nil {
		nodes = *graph
	}
	if nodes == nil {
		nodes, err = observedTopologyNodes(ctx, q, actor, tenant, fence)
		if err != nil {
			return nil, err
		}
		if graph != nil {
			*graph = nodes
		}
	}
	if !slices.ContainsFunc(nodes, func(node compiler.WireGuardTopologyNode) bool {
		identity := node.Catalog.InterfaceIdentities[exit.Digest()]
		return node.Signer.Scope == exit.Scope.NodeRecoveryScope && identity.State == domain.InventoryIdentityConfirmed &&
			identity.Confirmation != nil && identity.Confirmation.Revision == egress.Evidence.Selection.ConfirmationRevision
	}) {
		return unavailable("egress-identity-unverified")
	}
	from, ok := observedTopologyOrigin(nodes, role)
	if !ok {
		return unavailable("source-identity-unverified")
	}
	now := time.Now().UTC()
	authority := q.store.IdentityAuthority()
	request := compiler.ObservedTopologyRequest{
		TenantID: tenant, SubjectID: subject, SourceCandidateID: role.Discovery.CandidateID, Origin: from,
		Exit: compiler.TopologyEndpoint{Scope: exit.Scope.NodeRecoveryScope, InterfaceID: exit.InterfaceID}, Class: packet, PacketLength: query.GetPacketLength(),
	}
	if proof != nil {
		request.Previous = proof.Request.Previous
	}
	plan, err := compiler.PlanObservedTopologyPath(authority.ID, now, request, nodes)
	var approach compiler.OpenWrtMeshApproach
	var pending *domain.OpenWrtMeshPreparation
	if exit.Source.Kind == domain.InventoryOpenWrtNetifd && (err != nil || proof != nil) {
		if observed, found := compiler.OpenWrtMeshIngress(authority.ID, now, request, nodes); found {
			approach = observed
			pending = pendingOpenWrtTerminal(request, approach, egress)
		}
	}
	var candidate compiler.OPNsenseMeshOriginCandidate
	var hasCandidate bool
	preferOtherIngress := pending != nil && request.Previous != nil && len(request.Previous.Forward) != 0 &&
		len(approach.Hops) != 0 && approach.Hops[0].LinkID != request.Previous.Forward[0].LinkID
	if exit.Source.Kind == domain.InventoryOpenWrtNetifd && role.Discovery.Source.Kind == domain.InventoryOPNsenseConfigd &&
		(err != nil && (pending == nil || preferOtherIngress) || proof != nil && plan.ForwardOrigin.Model == domain.InventoryForwardingOPNsensePreparedModel) {
		scope := domain.RoleBindingSubject{TenantID: tenant, NodeID: role.NodeID, IngressPointID: role.IngressPointID, SubjectID: subject}
		candidate, hasCandidate = compiler.FindOPNsenseMeshOrigin(authority.ID, now, request, scope, nodes)
		if preferOtherIngress && candidate.Link.ID != request.Previous.Forward[0].LinkID {
			hasCandidate = false
		}
	}
	if err != nil {
		if hasCandidate {
			peer, reply := candidate.Link.Peers[0], candidate.Link.Peers[1]
			if peer.Local.Scope != request.Origin.Scope {
				peer, reply = reply, peer
			}
			if proof != nil {
				interfaces := map[domain.NodeRecoveryScope]map[string]bool{
					request.Origin.Scope: {request.Origin.InterfaceID: true},
					request.Exit.Scope:   {request.Exit.InterfaceID: true},
				}
				for _, link := range append([]compiler.TopologyLink{candidate.Link}, candidate.Transit...) {
					for _, hop := range link.Peers {
						if interfaces[hop.Local.Scope] == nil {
							interfaces[hop.Local.Scope] = make(map[string]bool)
						}
						interfaces[hop.Local.Scope][hop.Local.InterfaceID] = true
					}
				}
				reports := observedMeshInterfaceReports(nodes, interfaces)
				*proof = compiler.MeshRouteInput{AuthorityID: authority.ID, ObservedAt: now, Request: request, Reports: reports,
					EgressID: egress.EgressID, EgressRevision: egress.Revision, BaseRevision: proof.BaseRevision,
					OriginIngressPointID: role.IngressPointID, PendingPF: &candidate.Probe}
			}
			hop := func(from, to domain.NodeRecoveryScope, link string) *v1.ObservedTopologyPathHop {
				return &v1.ObservedTopologyPathHop{FromNodeId: from.NodeID, FromNamespaceId: from.NamespaceID,
					ToNodeId: to.NodeID, ToNamespaceId: to.NamespaceID, LinkId: link}
			}
			forward := []*v1.ObservedTopologyPathHop{hop(peer.Local.Scope, reply.Local.Scope, candidate.Link.ID)}
			at := reply.Local.Scope
			for _, link := range candidate.Transit {
				next := link.Peers[0].Remote.Scope
				if link.Peers[0].Local.Scope != at {
					next = link.Peers[1].Remote.Scope
				}
				forward = append(forward, hop(at, next, link.ID))
				at = next
			}
			back := make([]*v1.ObservedTopologyPathHop, 0, len(forward))
			for _, step := range slices.Backward(forward) {
				back = append(back, &v1.ObservedTopologyPathHop{FromNodeId: step.ToNodeId, FromNamespaceId: step.ToNamespaceId,
					ToNodeId: step.FromNodeId, ToNamespaceId: step.FromNamespaceId, LinkId: step.LinkId})
			}
			return &v1.ObservedTopologyPath{State: "preparable", Reason: "ingress-preparation-required",
				VerifiedUntil: candidate.Until.UTC().Format(time.RFC3339Nano),
				Forward:       forward, Reply: back}, nil
		}
		if pending != nil {
			if proof != nil {
				*proof = compiler.MeshRouteInput{AuthorityID: authority.ID, ObservedAt: now, Request: request,
					EgressID: egress.EgressID, EgressRevision: egress.Revision, BaseRevision: proof.BaseRevision, PendingOpenWrt: pending}
			}
			response := &v1.ObservedTopologyPath{State: "preparable", Reason: "terminal-preparation-required",
				VerifiedUntil: approach.VerifiedUntil.UTC().Format(time.RFC3339Nano)}
			for _, hop := range approach.Hops {
				response.Forward = append(response.Forward, &v1.ObservedTopologyPathHop{
					FromNodeId: hop.From.NodeID, FromNamespaceId: hop.From.NamespaceID,
					ToNodeId: hop.To.NodeID, ToNamespaceId: hop.To.NamespaceID, LinkId: hop.LinkID})
			}
			for _, hop := range slices.Backward(approach.Hops) {
				response.Reply = append(response.Reply, &v1.ObservedTopologyPathHop{
					FromNodeId: hop.To.NodeID, FromNamespaceId: hop.To.NamespaceID,
					ToNodeId: hop.From.NodeID, ToNamespaceId: hop.From.NamespaceID, LinkId: hop.LinkID})
			}
			return response, nil
		}
		var path *compiler.TopologyPathError
		if errors.As(err, &path) && path.Direction == "forward" {
			return unavailable("forward-path-unverified")
		}
		if errors.As(err, &path) && path.Direction == "return" {
			return unavailable("return-path-unverified")
		}
		return unavailable("native-path-unverified")
	}
	family := "ipv6"
	if packet.Source.First.Is4() {
		family = "ipv4"
	}
	if !slices.ContainsFunc(egress.Evidence.Paths, func(path domain.InventoryEgressPath) bool {
		gateway := ""
		if plan.ForwardExit.Gateway.IsValid() {
			gateway = plan.ForwardExit.Gateway.String()
		}
		return path.Family == family && path.RoutingTable == plan.ForwardExit.Table && path.Gateway == gateway
	}) {
		return unavailable("egress-path-changed")
	}
	// Check the exact selected egress revision and the shared auth fence
	// again after assembling the authorized graph.
	current, exists, err := q.store.LookupEgressRegistration(ctx, controller.AtomicIntentRead{TenantID: tenant, ResourceID: resource, AuthorizationFence: fence}, nil)
	if err != nil {
		return nil, err
	}
	if !exists || current.Archived || current.Revision != egress.Revision {
		return unavailable("egress-path-changed")
	}
	state := "observed"
	if plan.ForwardOrigin.Model == domain.InventoryForwardingOPNsensePreparedModel {
		state = "proposed"
	}
	if proof != nil {
		request.Previous = &plan.Choice
		*proof = compiler.MeshRouteInput{AuthorityID: authority.ID, ObservedAt: now, EgressID: egress.EgressID, EgressRevision: egress.Revision,
			BaseRevision: proof.BaseRevision, Request: request, Reports: observedMeshReports(plan, nodes),
			PendingOpenWrt: pending, ProposedPFOrigin: state == "proposed"}
		if proof.ProposedPFOrigin {
			proof.OriginIngressPointID = role.IngressPointID
			proof.PreparedPFPathDigest = plan.ForwardOrigin.PreparedOPNsense.PreparationDigest
			facts := plan.ForwardOrigin.PreparedOPNsense
			if hasCandidate && len(plan.Choice.Forward) == 1 && plan.Choice.Forward[0].LinkID == candidate.Link.ID &&
				facts.NextHop.Device == candidate.Probe.ExitDevice && facts.NextHop.Destination == candidate.Probe.Gateway {
				proof.PendingPF = &candidate.Probe
			}
		}
	}
	return &v1.ObservedTopologyPath{State: state, VerifiedUntil: plan.VerifiedUntil.UTC().Format(time.RFC3339Nano),
		Forward: topologyPathHops(plan.Witness.Trace.Forward, plan.ForwardScopes), Reply: topologyPathHops(plan.Witness.Trace.Return, plan.ReturnScopes)}, nil
}

func pendingOpenWrtTerminal(request compiler.ObservedTopologyRequest, approach compiler.OpenWrtMeshApproach,
	egress domain.EgressRegistration,
) *domain.OpenWrtMeshPreparation {
	packet := request.Class
	if approach.IngressNetwork == "" || approach.PeerDigest == "" {
		return nil
	}
	family := "ipv6"
	if packet.Source.First.Is4() {
		family = "ipv4"
	}
	for _, path := range egress.Evidence.Paths {
		if path.Family == family {
			gateway, err := netip.ParseAddr(path.Gateway)
			if err != nil {
				return nil
			}
			p := domain.OpenWrtMeshPreparation{SubjectID: request.SubjectID, EgressID: egress.EgressID, IngressNetwork: approach.IngressNetwork,
				EgressNetwork: egress.Evidence.NativeName, PeerDigest: approach.PeerDigest, Source: packet.Source.First,
				Destination: packet.Destination.First, Gateway: gateway, Table: path.RoutingTable,
				Protocol: uint8(packet.Protocols[0]), Port: packet.Ports.First, MaxPacketBytes: approach.MaxPacketBytes,
				VerifyFW4Forwarding: true}
			if p.Valid() {
				return &p
			}
		}
	}
	return nil
}

func topologyPathError(err error) error {
	switch {
	case errors.Is(err, controller.ErrForbidden):
		return kerrors.Forbidden("PERMISSION_DENIED", "The selected topology resources are unavailable to this account")
	case errors.Is(err, controller.ErrIntentNotFound):
		return kerrors.NotFound("PATH_RESOURCE_NOT_FOUND", "The selected device or exit was not found")
	case errors.Is(err, controller.ErrAuthorizationChanged), errors.Is(err, controller.ErrRevisionConflict), errors.Is(err, controller.ErrPlanConflict):
		return kerrors.Conflict("PREPARATION_CHANGED", "The policy or its preparation changed. Reload and try again")
	case errors.Is(err, controller.ErrInvalidRequest):
		return kerrors.BadRequest("INVALID_PATH_REQUEST", "A registered device, exit and exact packet selection are required")
	case errors.Is(err, etcd.ErrPreparationBusy):
		return kerrors.New(http.StatusTooManyRequests, "TOPOLOGY_PREPARATION_BUSY", "A different native check is already in progress")
	case errors.Is(err, controller.ErrPlanRejected), errors.Is(err, etcd.ErrMeshOpenWrtPreparationRequired), errors.Is(err, etcd.ErrMeshPFPreparationRequired):
		if diagnostic, ok := controller.CompilationRejectionDiagnostic(err); ok {
			switch diagnostic.Code {
			case compiler.MeshRetiredRole, compiler.MeshRebindRequired, compiler.MeshRetirementUnverified:
				return planerror.Rejected(err)
			}
		}
		return kerrors.New(http.StatusPreconditionFailed, "TOPOLOGY_PREPARATION_UNAVAILABLE", "The selected route does not have matching native preparation").
			WithMetadata(kerrors.FromError(planerror.Rejected(err)).Metadata)
	default:
		return topologyUnavailable()
	}
}

func observedTopologyFence(grant controller.CommitAuthorization, actor, tenant, resource, operation string) (domain.AuthFencePreconditions, error) {
	return controller.AuthorizeFenceUse(grant.Fence, grant.Epoch, domain.AuthUseRequest{
		ActorID: actor, TenantID: tenant, ResourceID: resource, Operation: operation}, grant.Decision)
}

func readObservedTopologyCatalog(ctx context.Context, q inventoryCatalogQuery, actor string, query domain.InventoryCatalogQuery, expected domain.AuthFencePreconditions) (domain.InventoryCatalogView, error) {
	grant, err := q.authorizer.AuthorizeInventoryCatalog(ctx, actor, query)
	if err != nil {
		return domain.InventoryCatalogView{}, err
	}
	fence, err := observedTopologyFence(grant, actor, query.TenantID, query.AuthorizationResource(), query.Operation())
	if err != nil {
		return domain.InventoryCatalogView{}, err
	}
	if fence != expected {
		return domain.InventoryCatalogView{}, controller.ErrAuthorizationChanged
	}
	return q.store.ListInventoryCatalog(ctx, query, actor, fence)
}

func readObservedTopologyRole(ctx context.Context, q inventoryCatalogQuery, actor, tenant, subject string, expected domain.AuthFencePreconditions) (*etcd.IngressSubjectRegistration, error) {
	grant, err := q.authorizer.AuthorizeSubjectRead(ctx, actor, tenant, subject)
	if err == nil {
		fence, err := observedTopologyFence(grant, actor, tenant, subject, domain.AuthOperationInventoryRead)
		if err != nil {
			return nil, err
		}
		if fence != expected {
			return nil, controller.ErrAuthorizationChanged
		}
		return q.store.LookupIngressSubject(ctx, tenant, subject, actor, fence)
	}
	if !errors.Is(err, controller.ErrForbidden) {
		return nil, err
	}
	// Use the same node-scoped catalogue that supplies the browser's device
	// picker. An unknown subject must be indistinguishable from a hidden one.
	nodes, err := readObservedTopologyCatalog(ctx, q, actor, domain.InventoryCatalogQuery{TenantID: tenant, Kind: domain.InventoryCatalogNodes}, expected)
	if err != nil {
		return nil, err
	}
	if !nodes.Complete || len(nodes.Nodes) > 32 {
		return nil, controller.ErrOutcomeUnknown
	}
	for _, node := range nodes.Nodes {
		query := domain.InventoryCatalogQuery{TenantID: tenant, Kind: domain.InventoryCatalogSubjects, NodeID: node.NodeID}
		catalog, err := readObservedTopologyCatalog(ctx, q, actor, query, expected)
		if errors.Is(err, controller.ErrForbidden) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if i := slices.IndexFunc(catalog.Subjects, func(record domain.InventoryCatalogSubject) bool { return record.SubjectID == subject }); i >= 0 {
			row := catalog.Subjects[i]
			return &etcd.IngressSubjectRegistration{TenantID: row.TenantID, NodeID: row.NodeID, IngressPointID: row.IngressPointID,
				SubjectID: row.SubjectID, Discovery: row.Discovery}, nil
		}
	}
	return nil, controller.ErrForbidden
}

func observedTopologyNodes(ctx context.Context, q inventoryCatalogQuery, actor, tenant string, expected domain.AuthFencePreconditions) ([]compiler.WireGuardTopologyNode, error) {
	nodes, err := readObservedTopologyCatalog(ctx, q, actor, domain.InventoryCatalogQuery{TenantID: tenant, Kind: domain.InventoryCatalogNodes}, expected)
	if err != nil {
		return nil, err
	}
	if !nodes.Complete || len(nodes.Nodes) > 32 {
		return nil, controller.ErrOutcomeUnknown
	}
	var input []compiler.WireGuardTopologyNode
	for _, node := range nodes.Nodes {
		view, err := readObservedTopologyCatalog(ctx, q, actor, domain.InventoryCatalogQuery{TenantID: tenant, Kind: domain.InventoryCatalogInterfaces,
			NodeID: node.NodeID, NamespaceID: node.NamespaceID}, expected)
		if errors.Is(err, controller.ErrForbidden) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if view.ObservationSigner != nil {
			input = append(input, compiler.WireGuardTopologyNode{Signer: *view.ObservationSigner, Catalog: view})
		}
	}
	return input, nil
}

func observedTopologyOrigin(nodes []compiler.WireGuardTopologyNode, subject *etcd.IngressSubjectRegistration) (compiler.TopologyEndpoint, bool) {
	var chosen compiler.TopologyEndpoint
	discovery := subject.Discovery
	for _, node := range nodes {
		scope := node.Signer.Scope
		if scope.TenantID != subject.TenantID || scope.NodeID != subject.NodeID || scope.NamespaceID != discovery.NamespaceID {
			continue
		}
		for _, stream := range node.Catalog.Observations {
			if stream.Freshness != domain.InventoryFresh || stream.LastObservation == nil {
				continue
			}
			o := stream.LastObservation.Observation
			if o.Scope.IngressPointID != subject.IngressPointID || o.Source != discovery.Source || o.Snapshot.Clients == nil {
				continue
			}
			for _, candidate := range o.Snapshot.Clients.Clients {
				if candidate.CandidateID != discovery.CandidateID {
					continue
				}
				next := compiler.TopologyEndpoint{Scope: scope, InterfaceID: candidate.InterfaceID}
				if chosen.InterfaceID != "" && chosen != next {
					return compiler.TopologyEndpoint{}, false
				}
				chosen = next
			}
		}
	}
	return chosen, chosen.InterfaceID != ""
}

func topologyPathHops(trace domain.DirectionalPathInput, scopes []domain.NodeRecoveryScope) []*v1.ObservedTopologyPathHop {
	result := make([]*v1.ObservedTopologyPathHop, 0, len(trace.Selections))
	for i, selected := range trace.Selections {
		from, to := scopes[i], scopes[i+1]
		result = append(result, &v1.ObservedTopologyPathHop{FromNodeId: from.NodeID, FromNamespaceId: from.NamespaceID, ToNodeId: to.NodeID, ToNamespaceId: to.NamespaceID, LinkId: selected.LinkID})
	}
	return result
}
