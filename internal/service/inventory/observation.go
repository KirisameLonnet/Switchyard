package inventory

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	kerrors "github.com/go-kratos/kratos/v2/errors"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

type ObservationQuery interface {
	ReadInventoryObservation(context.Context, Principal, domain.InventoryObservationScope, domain.InventorySource) (domain.InventoryObservationView, error)
}

const defaultInventoryPageSize = 32
const maximumInventoryPageSize = 128

type inventoryPageCursor struct {
	Version           string `json:"schemaVersion"`
	ObservationDigest string `json:"observationSha256"`
	Offset            uint32 `json:"offset"`
	PageSize          uint32 `json:"pageSize"`
}

func inventoryRequestScope(req *v1.GetInventoryObservationRequest) (domain.InventoryObservationScope, domain.InventorySource) {
	scope := domain.InventoryObservationScope{NodeRecoveryScope: domain.NodeRecoveryScope{TenantID: req.GetTenantId(), NodeID: req.GetNodeId(), NamespaceID: req.GetNamespaceId()}, IngressPointID: req.GetIngressPointId()}
	source := domain.InventorySource{NativeKey: req.GetSourceKey()}
	switch req.GetSourceKind() {
	case v1.InventorySourceKind_INVENTORY_SOURCE_KIND_LINUX_NETLINK:
		source.Kind = domain.InventoryLinuxNetlink
	case v1.InventorySourceKind_INVENTORY_SOURCE_KIND_OPENWRT_NETIFD:
		source.Kind = domain.InventoryOpenWrtNetifd
	case v1.InventorySourceKind_INVENTORY_SOURCE_KIND_OPNSENSE_CONFIGD:
		source.Kind = domain.InventoryOPNsenseConfigd
	}
	return scope, source
}

func (s *Service) getInventoryObservation(ctx context.Context, req *v1.GetInventoryObservationRequest) (*v1.GetInventoryObservationResponse, error) {
	scope, source := inventoryRequestScope(req)
	if ctx == nil || req == nil || !scope.Valid() || !source.Valid() || req.GetPageSize() > maximumInventoryPageSize ||
		len(req.GetPageToken()) > 2048 || len(req.ProtoReflect().GetUnknown()) != 0 || !validObservationTransport(ctx, req) {
		return nil, kerrors.BadRequest("INVALID_REQUEST", "A valid node inventory scope and page are required")
	}
	if !s.configured() || isNil(s.observations) {
		return nil, kerrors.ServiceUnavailable("INVENTORY_NOT_CONFIGURED", "Inventory observations are unavailable")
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
	view, err := s.observations.ReadInventoryObservation(ctx, principal, scope, source)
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
		return nil, kerrors.ServiceUnavailable("INVENTORY_UNAVAILABLE", "Inventory observations are unavailable")
	}
	if view.Freshness == domain.InventoryUnknown && view.LastObservation == nil {
		if req.GetPageToken() != "" {
			return nil, inventoryPageChanged()
		}
		return &v1.GetInventoryObservationResponse{Freshness: v1.InventoryFreshness_INVENTORY_FRESHNESS_UNKNOWN}, nil
	}
	if view.LastObservation == nil || view.Freshness != domain.InventoryFresh && view.Freshness != domain.InventoryStale {
		return nil, kerrors.InternalServer("INVENTORY_INCONSISTENT", "Inventory data is inconsistent")
	}
	proof := view.LastObservation
	o := proof.Observation
	hash, hashErr := o.Snapshot.Hash()
	if hashErr != nil || hash != o.SnapshotHash || o.Scope != scope || o.Source != source || o.Time().IsZero() || o.SchemaVersion != domain.InventoryObservationVersion {
		return nil, kerrors.InternalServer("INVENTORY_INCONSISTENT", "Inventory data is inconsistent")
	}
	raw, err := json.Marshal(proof)
	if err != nil {
		return nil, kerrors.InternalServer("INVENTORY_INCONSISTENT", "Inventory data is inconsistent")
	}
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	size := req.GetPageSize()
	if size == 0 {
		size = defaultInventoryPageSize
	}
	offset := uint32(0)
	if req.GetPageToken() != "" {
		encoded, err := base64.RawURLEncoding.Strict().DecodeString(req.GetPageToken())
		var cursor inventoryPageCursor
		if err != nil || json.Unmarshal(encoded, &cursor) != nil {
			return nil, kerrors.BadRequest("INVALID_PAGE_TOKEN", "Inventory page token is invalid")
		}
		canonical, err := json.Marshal(cursor)
		if err != nil || !bytes.Equal(canonical, encoded) || cursor.Version != "switchyard.inventory-page.v1" || cursor.Offset == 0 || cursor.PageSize != size {
			return nil, kerrors.BadRequest("INVALID_PAGE_TOKEN", "Inventory page token is invalid")
		}
		if cursor.ObservationDigest != digest || cursor.Offset >= uint32(len(o.Snapshot.Interfaces)) {
			return nil, inventoryPageChanged()
		}
		offset = cursor.Offset
	}
	freshness := v1.InventoryFreshness_INVENTORY_FRESHNESS_STALE
	if view.Freshness == domain.InventoryFresh && o.FreshAt(time.Now()) {
		freshness = v1.InventoryFreshness_INVENTORY_FRESHNESS_FRESH
	}
	visibility := v1.InventoryVisibility_INVENTORY_VISIBILITY_UNKNOWN
	if o.Snapshot.Visibility == domain.SubjectIndividual {
		visibility = v1.InventoryVisibility_INVENTORY_VISIBILITY_INDIVIDUAL
	}
	if o.Snapshot.Visibility == domain.SubjectAggregate {
		visibility = v1.InventoryVisibility_INVENTORY_VISIBILITY_AGGREGATE
	}
	result := &v1.GetInventoryObservationResponse{Freshness: freshness,
		Observation: &v1.InventoryObservationMetadata{SchemaVersion: o.SchemaVersion, AuthorityId: o.AuthorityID, AuthorityEpoch: o.AuthorityEpoch, AuthorityGeneration: o.AuthorityGeneration,
			TenantId: scope.TenantID, NodeId: scope.NodeID, NamespaceId: scope.NamespaceID, IngressPointId: scope.IngressPointID, SourceKind: req.SourceKind, SourceKey: source.NativeKey,
			BootId: o.BootID, PreviousBootId: o.PreviousBootID, Sequence: o.Sequence, ObservedAt: o.ObservedAt, SnapshotHash: o.SnapshotHash, ObservationSha256: digest,
			Complete: o.Snapshot.Complete, Visibility: visibility, NativeVersion: o.Snapshot.NativeVersion}, Interfaces: make([]*v1.NativeInventoryInterface, 0, size)}
	end := offset + size
	if end > uint32(len(o.Snapshot.Interfaces)) {
		end = uint32(len(o.Snapshot.Interfaces))
	}
	for _, item := range o.Snapshot.Interfaces[offset:end] {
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
		result.Interfaces = append(result.Interfaces, &v1.NativeInventoryInterface{InterfaceId: item.InterfaceID, Identity: identity, NativeConfigId: item.NativeConfigID,
			NativeName: item.NativeName, NativeDescription: item.NativeDescription, AddressFamilies: append([]string{}, item.AddressFamilies...), Link: link, Mtu: item.MTU,
			ManagementState: v1.ManagementState_MANAGEMENT_STATE_UNMANAGED})
	}
	if end < uint32(len(o.Snapshot.Interfaces)) {
		cursor, err := json.Marshal(inventoryPageCursor{"switchyard.inventory-page.v1", digest, end, size})
		if err != nil {
			return nil, fmt.Errorf("encode inventory page: %w", err)
		}
		result.NextPageToken = base64.RawURLEncoding.EncodeToString(cursor)
	}
	if census := o.Snapshot.Clients; census != nil {
		result.ClientCensus = &v1.NativeInventoryClientCensus{Complete: census.Complete, InterfaceIds: append([]string{}, census.Interfaces...), Coverage: append([]string{}, census.Coverage...), Clients: []*v1.NativeInventoryClient{}}
		for _, row := range census.Clients {
			visibility := v1.InventoryVisibility_INVENTORY_VISIBILITY_UNKNOWN
			if row.Visibility == domain.SubjectIndividual {
				visibility = v1.InventoryVisibility_INVENTORY_VISIBILITY_INDIVIDUAL
			}
			if row.Visibility == domain.SubjectAggregate {
				visibility = v1.InventoryVisibility_INVENTORY_VISIBILITY_AGGREGATE
			}
			result.ClientCensus.Clients = append(result.ClientCensus.Clients, &v1.NativeInventoryClient{CandidateId: row.CandidateID, InterfaceId: row.InterfaceID, Kind: row.Kind, LocalKey: row.LocalKey, NativeName: row.NativeName, Addresses: append([]string{}, row.Addresses...), Sources: append([]string{}, row.Sources...), Visibility: visibility, State: row.State, ManagementState: v1.ManagementState_MANAGEMENT_STATE_UNMANAGED})
		}
	}
	return result, nil
}

func inventoryPageChanged() error {
	return kerrors.Conflict("INVENTORY_CHANGED", "Inventory observation changed; restart pagination")
}
