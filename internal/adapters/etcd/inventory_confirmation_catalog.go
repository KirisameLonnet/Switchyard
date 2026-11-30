package etcd

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	"switchyard/internal/domain"
)

// Confirmation rows are already part of the catalogue's fenced MVCC range.
// No later lookup can attach consent from another revision to those interfaces.
func (s *Store) catalogInterfaceIdentities(q domain.InventoryCatalogQuery, prefix string, rows map[string]*mvccpb.KeyValue, observations []domain.InventoryObservationView) (map[string]domain.InventoryInterfaceIdentityView, error) {
	refs := map[string]domain.InventoryInterfaceReference{}
	for key := range rows {
		parts := strings.Split(strings.TrimPrefix(key, prefix), "/")
		if len(parts) < 2 || parts[1] != "interface-confirmations" {
			continue
		}
		if len(parts) < 7 {
			return nil, ErrInventoryState
		}
		decoded := make([]string, 5)
		for i, index := range []int{0, 2, 3, 4, 5} {
			value, ok := canonicalCatalogComponent(parts[index])
			if !ok {
				return nil, ErrInventoryState
			}
			decoded[i] = value
		}
		if q.NamespaceID != "" && decoded[0] != q.NamespaceID {
			continue
		}
		ref := domain.InventoryInterfaceReference{Scope: domain.InventoryObservationScope{NodeRecoveryScope: domain.NodeRecoveryScope{TenantID: q.TenantID, NodeID: q.NodeID, NamespaceID: decoded[0]}, IngressPointID: decoded[1]}, Source: domain.InventorySource{Kind: domain.InventorySourceKind(decoded[2]), NativeKey: decoded[3]}, InterfaceID: decoded[4]}
		if !ref.Valid() {
			return nil, ErrInventoryState
		}
		switch parts[6] {
		case "current", "generation":
			if len(parts) != 7 {
				return nil, ErrInventoryState
			}
		case "revisions":
			if len(parts) != 8 {
				return nil, ErrInventoryState
			}
			revision, err := strconv.ParseUint(parts[7], 10, 64)
			if err != nil || revision == 0 || strconv.FormatUint(revision, 10) != parts[7] {
				return nil, ErrInventoryState
			}
		case "operations":
			if len(parts) != 9 {
				return nil, ErrInventoryState
			}
			for _, part := range parts[7:] {
				if _, ok := canonicalCatalogComponent(part); !ok {
					return nil, ErrInventoryState
				}
			}
		default:
			return nil, ErrInventoryState
		}
		refs[ref.Digest()] = ref
	}
	records := map[string]*domain.InventoryInterfaceConfirmation{}
	for digest, ref := range refs {
		keys := inventoryInterfaceConfirmationKeys(s.root, ref)
		current := rows[keys.current]
		if current == nil {
			return nil, ErrInventoryState
		}
		var header domain.InventoryInterfaceConfirmation
		if json.Unmarshal(current.Value, &header) != nil {
			return nil, ErrInventoryState
		}
		c, err := decodeInventoryInterfaceConfirmation(current, rows[keys.generation], rows[keys.revision(header.Revision)], ref)
		if err != nil || c.AuthorityID != s.writer.head.AuthorityID || c.AuthorityGeneration > s.writer.head.Generation || c.AuthorityGeneration == s.writer.head.Generation && c.AuthorityEpoch != s.writer.head.Epoch {
			return nil, ErrInventoryState
		}
		if !validInventoryConfirmationReceipt(rows[keys.operation(c.ActorID, c.OperationID)], c, current.ModRevision) {
			return nil, ErrInventoryState
		}
		records[digest] = &c
	}
	result := map[string]domain.InventoryInterfaceIdentityView{}
	for _, observation := range observations {
		if observation.LastObservation == nil {
			return nil, ErrInventoryState
		}
		o := observation.LastObservation.Observation
		for _, item := range o.Snapshot.Interfaces {
			ref := domain.InventoryInterfaceReference{Scope: o.Scope, Source: o.Source, InterfaceID: item.InterfaceID}
			key := ref.Digest()
			identity, err := domain.AssessInventoryInterfaceIdentity(ref, observation, records[key], time.Now())
			if err != nil {
				return nil, err
			}
			result[key] = identity
		}
	}
	return result, nil
}
