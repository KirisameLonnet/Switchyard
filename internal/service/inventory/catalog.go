package inventory

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"sort"
	"strings"
	"time"

	kerrors "github.com/go-kratos/kratos/v2/errors"
	"google.golang.org/protobuf/proto"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

type CatalogQuery interface {
	ReadCatalog(context.Context, Principal, domain.InventoryCatalogQuery) (domain.InventoryCatalogView, error)
}

func NewFencedCatalog(auth Authenticator, subjects SubjectQuery, observations ObservationQuery, catalog CatalogQuery, confirmers ...InterfaceConfirmer) (*Service, error) {
	service, err := NewFenced(auth, subjects, observations)
	if err != nil {
		return nil, err
	}
	if isNil(catalog) {
		return nil, kerrors.ServiceUnavailable("INVENTORY_NOT_CONFIGURED", "Inventory catalog is unavailable")
	}
	service.catalog = catalog
	if len(confirmers) > 1 || len(confirmers) == 1 && isNil(confirmers[0]) {
		return nil, kerrors.ServiceUnavailable("INVENTORY_NOT_CONFIGURED", "Inventory confirmation is unavailable")
	}
	if len(confirmers) == 1 {
		service.confirmer = confirmers[0]
	}
	return service, nil
}

func catalogQueryRequest(req *v1.ListInventoryRequest) domain.InventoryCatalogQuery {
	q := domain.InventoryCatalogQuery{TenantID: req.GetTenantId(), NodeID: req.GetNodeId(), NamespaceID: req.GetNamespaceId(), IngressPointID: req.GetIngressPointId(), ResourceID: req.GetResourceId(), Search: strings.TrimSpace(req.GetSearch())}
	switch req.GetKind() {
	case v1.InventoryCatalogKind_INVENTORY_CATALOG_KIND_NODES:
		q.Kind = domain.InventoryCatalogNodes
	case v1.InventoryCatalogKind_INVENTORY_CATALOG_KIND_INTERFACES:
		q.Kind = domain.InventoryCatalogInterfaces
	case v1.InventoryCatalogKind_INVENTORY_CATALOG_KIND_SUBJECTS:
		q.Kind = domain.InventoryCatalogSubjects
	case v1.InventoryCatalogKind_INVENTORY_CATALOG_KIND_EGRESSES:
		q.Kind = domain.InventoryCatalogEgresses
	case v1.InventoryCatalogKind_INVENTORY_CATALOG_KIND_CLIENTS:
		q.Kind = domain.InventoryCatalogClients
	}
	return q
}

func (s *Service) listInventory(ctx context.Context, req *v1.ListInventoryRequest) (*v1.ListInventoryResponse, error) {
	q := catalogQueryRequest(req)
	if ctx == nil || req == nil || !q.Valid() || req.GetPageSize() > maximumInventoryPageSize || len(req.GetPageToken()) > 2048 || len(req.ProtoReflect().GetUnknown()) != 0 || !validCatalogTransport(ctx, req) {
		return nil, kerrors.BadRequest("INVALID_REQUEST", "A valid inventory category, exact scope and page are required")
	}
	if !s.configured() || isNil(s.catalog) {
		return nil, kerrors.ServiceUnavailable("INVENTORY_NOT_CONFIGURED", "Inventory catalog is unavailable")
	}
	if err := contextFailure(ctx); err != nil {
		return nil, err
	}
	principal, err := s.authenticator.Authenticate(ctx)
	if cancelled := contextFailure(ctx); cancelled != nil {
		return nil, cancelled
	}
	if onlySentinel(err, ErrUnauthenticated) || err == nil && strings.TrimSpace(principal.ID) == "" {
		return nil, kerrors.Unauthorized("UNAUTHENTICATED", "Authentication is required")
	}
	if err != nil {
		return nil, kerrors.ServiceUnavailable("AUTHENTICATION_UNAVAILABLE", "Authentication is unavailable")
	}
	view, err := s.catalog.ReadCatalog(ctx, principal, q)
	if cancelled := contextFailure(ctx); cancelled != nil {
		return nil, cancelled
	}
	if onlySentinel(err, ErrSubjectForbidden) {
		return nil, kerrors.Forbidden("PERMISSION_DENIED", "Access is denied")
	}
	if onlySentinel(err, ErrSubjectAuthorizationUnavailable) {
		return nil, kerrors.ServiceUnavailable("AUTHORIZATION_UNAVAILABLE", "Authorization is unavailable")
	}
	if err != nil {
		return nil, kerrors.ServiceUnavailable("INVENTORY_UNAVAILABLE", "Inventory catalog is unavailable")
	}
	response, err := projectInventoryCatalog(q, view)
	if err != nil {
		return nil, err
	}
	size := req.GetPageSize()
	if size == 0 {
		size = defaultInventoryPageSize
	}
	offset := uint32(0)
	if req.GetPageToken() != "" {
		raw, err := base64.RawURLEncoding.Strict().DecodeString(req.GetPageToken())
		var cursor inventoryPageCursor
		if err != nil || json.Unmarshal(raw, &cursor) != nil {
			return nil, kerrors.BadRequest("INVALID_PAGE_TOKEN", "Inventory page token is invalid")
		}
		canonical, err := json.Marshal(cursor)
		if err != nil || !bytes.Equal(canonical, raw) || cursor.Version != "switchyard.inventory-catalog-page.v1" || cursor.Offset == 0 || cursor.PageSize != size {
			return nil, kerrors.BadRequest("INVALID_PAGE_TOKEN", "Inventory page token is invalid")
		}
		if cursor.ObservationDigest != response.SnapshotHash || cursor.Offset >= uint32(len(response.Items)) {
			return nil, inventoryPageChanged()
		}
		offset = cursor.Offset
	}
	end := min(offset+size, uint32(len(response.Items)))
	if end < uint32(len(response.Items)) {
		raw, _ := json.Marshal(inventoryPageCursor{"switchyard.inventory-catalog-page.v1", response.SnapshotHash, end, size})
		response.NextPageToken = base64.RawURLEncoding.EncodeToString(raw)
	}
	response.Items = response.Items[offset:end]
	return response, nil
}

func catalogID(parts ...string) string {
	raw, _ := json.Marshal(parts)
	return base64.RawURLEncoding.EncodeToString(raw)
}

func projectInventoryCatalog(q domain.InventoryCatalogQuery, view domain.InventoryCatalogView) (*v1.ListInventoryResponse, error) {
	inconsistent := func() (*v1.ListInventoryResponse, error) {
		return nil, kerrors.InternalServer("INVENTORY_INCONSISTENT", "Inventory data is inconsistent")
	}
	if view.AuthorityEpoch == "" || view.AuthorityGeneration == 0 {
		return inconsistent()
	}
	response := &v1.ListInventoryResponse{AuthorityEpoch: view.AuthorityEpoch, AuthorityGeneration: view.AuthorityGeneration, InputGeneration: view.InputGeneration, InputDigest: view.InputDigest, Complete: view.Complete, Items: []*v1.InventoryCatalogItem{}}
	sourcePins := []string{}
	identities := view.InterfaceIdentities
	now := time.Now()
	matches := inventoryCatalogMatcher(q.Search)
	switch q.Kind {
	case domain.InventoryCatalogNodes:
		for _, node := range view.Nodes {
			if node.TenantID != q.TenantID || !(domain.InventoryObservationScope{NodeRecoveryScope: node, IngressPointID: "validation"}).Valid() {
				return inconsistent()
			}
			details := view.NodeDetails[node]
			response.Items = append(response.Items, &v1.InventoryCatalogItem{Id: catalogID("node", node.TenantID, node.NodeID, node.NamespaceID),
				Value: &v1.InventoryCatalogItem_Node{Node: &v1.InventoryNode{TenantId: node.TenantID, NodeId: node.NodeID, NamespaceId: node.NamespaceID,
					Alias: details.Alias, Platform: string(details.Platform), ConnectionState: details.ConnectionState}}})
		}
	case domain.InventoryCatalogSubjects:
		for _, subject := range view.Subjects {
			if subject.TenantID != q.TenantID || subject.NodeID != q.NodeID || q.IngressPointID != "" && subject.IngressPointID != q.IngressPointID || !validSubjectID(subject.SubjectID) || !validSubjectID(subject.IngressPointID) {
				return inconsistent()
			}
			if matches(subject.Alias, subject.ObservedName, subject.ObservedAddresses) {
				response.Items = append(response.Items, &v1.InventoryCatalogItem{Id: catalogID("subject", subject.TenantID, subject.SubjectID), Value: &v1.InventoryCatalogItem_Subject{Subject: catalogSubjectMessage(subject)}})
			}
		}
	case domain.InventoryCatalogInterfaces, domain.InventoryCatalogClients:
		registrations := map[string]domain.InventoryCatalogSubject{}
		for _, subject := range view.Subjects {
			if subject.Discovery == nil {
				continue
			}
			if subject.TenantID != q.TenantID || subject.NodeID != q.NodeID || !subject.Discovery.Valid() {
				return inconsistent()
			}
			if _, exists := registrations[subject.Discovery.CandidateID]; exists {
				return inconsistent()
			}
			registrations[subject.Discovery.CandidateID] = subject
		}
		for _, observed := range view.Observations {
			if observed.LastObservation == nil || observed.Freshness != domain.InventoryFresh && observed.Freshness != domain.InventoryStale {
				return inconsistent()
			}
			proof := observed.LastObservation
			o := proof.Observation
			if o.Scope.TenantID != q.TenantID || o.Scope.NodeID != q.NodeID || q.NamespaceID != "" && o.Scope.NamespaceID != q.NamespaceID || !o.Scope.Valid() || !o.Source.Valid() {
				return inconsistent()
			}
			hash, err := o.Snapshot.Hash()
			if err != nil || hash != o.SnapshotHash {
				return inconsistent()
			}
			raw, _ := json.Marshal(proof)
			sum := sha256.Sum256(raw)
			metadata := inventoryMetadata(o, hex.EncodeToString(sum[:]))
			freshness := v1.InventoryFreshness_INVENTORY_FRESHNESS_STALE
			if observed.Freshness == domain.InventoryFresh && o.FreshAt(now) {
				freshness = v1.InventoryFreshness_INVENTORY_FRESHNESS_FRESH
			}
			// Empty complete observations also fence the page. Their sequence or
			// boot may change while another source still supplies visible rows.
			sourcePins = append(sourcePins, catalogID(o.Scope.NamespaceID, o.Scope.IngressPointID, string(o.Source.Kind), o.Source.NativeKey, metadata.ObservationSha256, freshness.String()))
			if q.Kind == domain.InventoryCatalogClients {
				census := o.Snapshot.Clients
				if census == nil {
					continue
				}
				byID := map[string]domain.InventoryInterface{}
				for _, item := range o.Snapshot.Interfaces {
					byID[item.InterfaceID] = item
				}
				source := &v1.InventoryClientSource{Observation: metadata, Freshness: freshness, Coverage: append([]string{}, census.Coverage...)}
				for _, id := range census.Interfaces {
					source.Interfaces = append(source.Interfaces, inventoryInterface(byID[id]))
				}
				response.ClientSources = append(response.ClientSources, source)
				for _, client := range census.Clients {
					if client.CandidateID != domain.InventoryClientFingerprint(o.Scope, o.Source, client) {
						return inconsistent()
					}
					if view.TransitClients[client.CandidateID] {
						continue
					}
					id := catalogID("client", q.TenantID, q.NodeID, o.Scope.NamespaceID, o.Scope.IngressPointID, string(o.Source.Kind), o.Source.NativeKey, client.CandidateID)
					row := &v1.InventoryDiscoveredClient{Observation: metadata, Freshness: freshness, Interface: inventoryInterface(byID[client.InterfaceID]), Candidate: inventoryClient(client)}
					var alias *string
					if subject, ok := registrations[client.CandidateID]; ok {
						if subject.IngressPointID != o.Scope.IngressPointID || subject.Discovery.NamespaceID != o.Scope.NamespaceID || subject.Discovery.Source != o.Source {
							return inconsistent()
						}
						alias = subject.Alias
						row.RegisteredSubject = catalogSubjectMessage(subject)
					}
					if matches(alias, client.NativeName, client.Addresses) {
						response.Items = append(response.Items, &v1.InventoryCatalogItem{Id: id, Value: &v1.InventoryCatalogItem_DiscoveredClient{DiscoveredClient: row}})
					}
				}
				continue
			}
			for _, item := range o.Snapshot.Interfaces {
				id := catalogID("interface", q.TenantID, q.NodeID, o.Scope.NamespaceID, o.Scope.IngressPointID, string(o.Source.Kind), o.Source.NativeKey, item.InterfaceID)
				ref := domain.InventoryInterfaceReference{Scope: o.Scope, Source: o.Source, InterfaceID: item.InterfaceID}
				identity, err := projectInventoryIdentity(ref, observed, identities[ref.Digest()].Confirmation, now)
				if err != nil {
					return inconsistent()
				}
				observed := &v1.InventoryObservedInterface{Observation: metadata, Freshness: freshness, Interface: inventoryInterface(item), IdentityResolution: identity}
				if freshness == v1.InventoryFreshness_INVENTORY_FRESHNESS_FRESH && identity.State == v1.InventoryIdentityState_INVENTORY_IDENTITY_STATE_CONFIRMED {
					for _, path := range item.EgressPaths {
						observed.EgressPaths = append(observed.EgressPaths, &v1.InventoryObservedEgressPath{ObservationId: path.ObservationID(ref),
							Family: path.Family, NativeDevice: path.NativeDevice, RoutingTable: path.RoutingTable, Gateway: path.Gateway, Metric: path.Metric})
					}
				}
				response.Items = append(response.Items, &v1.InventoryCatalogItem{Id: id, Value: &v1.InventoryCatalogItem_ObservedInterface{ObservedInterface: observed}})
			}
		}
	case domain.InventoryCatalogEgresses:
		for _, egress := range view.Egresses {
			if egress.EgressID == "" || egress.NodeID == "" || egress.NamespaceID == "" || egress.NativeInterface == "" {
				return inconsistent()
			}
			id := catalogID("egress", q.TenantID, q.ResourceID, egress.NodeID, egress.NamespaceID, egress.SubjectID, egress.EgressID, egress.Family, egress.NativeInterface, egress.Gateway, egress.LeaseID)
			response.Items = append(response.Items, &v1.InventoryCatalogItem{Id: id, Value: &v1.InventoryCatalogItem_Egress{Egress: &v1.InventoryEgressCandidate{EgressId: egress.EgressID, NodeId: egress.NodeID, NamespaceId: egress.NamespaceID, SubjectId: egress.SubjectID, Platform: egress.Platform,
				NativeInterfaceReference: egress.NativeInterface, NativeConfigurationId: egress.NativeConfigurationID, Gateway: egress.Gateway, AddressFamily: egress.Family, LeaseId: egress.LeaseID, FrozenAvailability: egress.Availability, RequiresIdentityConfirmation: true,
				RegisteredEgressId: egress.RegisteredEgressID, RegisteredEgressAlias: egress.RegisteredEgressAlias, RegisteredEgressRevision: egress.RegisteredEgressRevision,
				PolicySelectable: egress.PolicySelectable}}})
		}
	}
	if len(response.Items) > 32768 {
		return nil, kerrors.ServiceUnavailable("INVENTORY_UNAVAILABLE", "Inventory catalog exceeds the supported size")
	}
	sort.Slice(response.ClientSources, func(i, j int) bool {
		return response.ClientSources[i].Observation.ObservationSha256 < response.ClientSources[j].Observation.ObservationSha256
	})
	sort.Slice(response.Items, func(i, j int) bool { return response.Items[i].Id < response.Items[j].Id })
	for i := 1; i < len(response.Items); i++ {
		if response.Items[i].Id == response.Items[i-1].Id {
			return inconsistent()
		}
	}
	// Stream the canonical rows into the digest instead of duplicating the
	// entire catalogue as one large serialization allocation.
	digest := sha256.New()
	write := func(raw []byte) {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(raw)))
		digest.Write(size[:])
		digest.Write(raw)
	}
	query, _ := json.Marshal(q)
	write(query)
	base := &v1.ListInventoryResponse{AuthorityEpoch: response.AuthorityEpoch, AuthorityGeneration: response.AuthorityGeneration, InputGeneration: response.InputGeneration, InputDigest: response.InputDigest, Complete: response.Complete}
	raw, err := (proto.MarshalOptions{Deterministic: true}).Marshal(base)
	if err != nil {
		return inconsistent()
	}
	write(raw)
	sort.Strings(sourcePins)
	for _, pin := range sourcePins {
		write([]byte(pin))
	}
	for _, item := range response.Items {
		raw, err := (proto.MarshalOptions{Deterministic: true}).Marshal(item)
		if err != nil {
			return inconsistent()
		}
		write(raw)
	}
	response.SnapshotHash = hex.EncodeToString(digest.Sum(nil))
	return response, nil
}

func catalogSubjectMessage(subject domain.InventoryCatalogSubject) *v1.IngressSubject {
	return &v1.IngressSubject{TenantId: subject.TenantID, NodeId: subject.NodeID, IngressPointId: subject.IngressPointID,
		SubjectId: subject.SubjectID, Alias: subject.Alias, AliasRevision: subject.AliasRevision, ObservedName: subject.ObservedName,
		ObservedAddresses: subject.ObservedAddresses, RegisteredClient: subject.Discovery != nil, ManagementState: v1.ManagementState_MANAGEMENT_STATE_UNMANAGED}
}

func inventoryCatalogMatcher(search string) func(*string, string, []string) bool {
	query := strings.ToLower(search)
	address, _ := netip.ParseAddr(query)
	prefix, _ := netip.ParsePrefix(query)
	return func(alias *string, name string, addresses []string) bool {
		if query == "" || alias != nil && strings.Contains(strings.ToLower(*alias), query) || strings.Contains(strings.ToLower(name), query) {
			return true
		}
		for _, raw := range addresses {
			candidate, err := netip.ParsePrefix(raw)
			if err == nil && (address.IsValid() && candidate.Contains(address.WithZone("")) || prefix.IsValid() && candidate.Overlaps(prefix)) {
				return true
			}
			if !address.IsValid() && !prefix.IsValid() && strings.Contains(raw, query) {
				return true
			}
		}
		return false
	}
}

func inventoryMetadata(o domain.InventoryObservation, digest string) *v1.InventoryObservationMetadata {
	kind := v1.InventorySourceKind_INVENTORY_SOURCE_KIND_UNSPECIFIED
	switch o.Source.Kind {
	case domain.InventoryLinuxNetlink:
		kind = v1.InventorySourceKind_INVENTORY_SOURCE_KIND_LINUX_NETLINK
	case domain.InventoryOpenWrtNetifd:
		kind = v1.InventorySourceKind_INVENTORY_SOURCE_KIND_OPENWRT_NETIFD
	case domain.InventoryOPNsenseConfigd:
		kind = v1.InventorySourceKind_INVENTORY_SOURCE_KIND_OPNSENSE_CONFIGD
	}
	visibility := v1.InventoryVisibility_INVENTORY_VISIBILITY_UNKNOWN
	if o.Snapshot.Visibility == domain.SubjectIndividual {
		visibility = v1.InventoryVisibility_INVENTORY_VISIBILITY_INDIVIDUAL
	}
	if o.Snapshot.Visibility == domain.SubjectAggregate {
		visibility = v1.InventoryVisibility_INVENTORY_VISIBILITY_AGGREGATE
	}
	return &v1.InventoryObservationMetadata{SchemaVersion: o.SchemaVersion, AuthorityId: o.AuthorityID, AuthorityEpoch: o.AuthorityEpoch, AuthorityGeneration: o.AuthorityGeneration, TenantId: o.Scope.TenantID, NodeId: o.Scope.NodeID, NamespaceId: o.Scope.NamespaceID, IngressPointId: o.Scope.IngressPointID,
		SourceKind: kind, SourceKey: o.Source.NativeKey, BootId: o.BootID, PreviousBootId: o.PreviousBootID, Sequence: o.Sequence, ObservedAt: o.ObservedAt, SnapshotHash: o.SnapshotHash, ObservationSha256: digest, Complete: o.Snapshot.Complete, Visibility: visibility, NativeVersion: o.Snapshot.NativeVersion}
}

func inventoryInterface(item domain.InventoryInterface) *v1.NativeInventoryInterface {
	identity := v1.InventoryInterfaceIdentity_INVENTORY_INTERFACE_IDENTITY_UNCERTAIN
	if item.Identity == domain.InventoryInterfaceKnown {
		identity = v1.InventoryInterfaceIdentity_INVENTORY_INTERFACE_IDENTITY_KNOWN
	}
	link := v1.InventoryLinkState_INVENTORY_LINK_STATE_UNKNOWN
	if item.Link == domain.InventoryLinkUp {
		link = v1.InventoryLinkState_INVENTORY_LINK_STATE_UP
	}
	if item.Link == domain.InventoryLinkDown {
		link = v1.InventoryLinkState_INVENTORY_LINK_STATE_DOWN
	}
	return &v1.NativeInventoryInterface{InterfaceId: item.InterfaceID, Identity: identity, NativeConfigId: item.NativeConfigID, NativeName: item.NativeName, NativeDescription: item.NativeDescription, AddressFamilies: append([]string{}, item.AddressFamilies...), Link: link, Mtu: item.MTU, ManagementState: v1.ManagementState_MANAGEMENT_STATE_UNMANAGED}
}
