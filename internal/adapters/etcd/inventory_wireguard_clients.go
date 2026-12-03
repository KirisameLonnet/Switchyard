package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"slices"
	"strings"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
	"switchyard/internal/inventory"
)

// This index is a projection of an accepted signed observation. It contains
// only configured public-key digests and changes with topology or a new boot,
// so routine observation refreshes do not race client registration.
type wireGuardCensusRecord struct {
	Scope         domain.InventoryObservationScope `json:"scope"`
	Source        domain.InventorySource           `json:"source"`
	Epoch         string                           `json:"epoch"`
	Generation    uint64                           `json:"generation"`
	Signer        string                           `json:"signer"`
	BootID        string                           `json:"bootId"`
	BootStartedAt time.Time                        `json:"bootStartedAt"`
	Peers         map[string][]string              `json:"peers"`
}

func wireGuardCensusPrefix(root, tenant string) string {
	return root + "/tenants/" + component(tenant) + "/inventory/wireguard-census/"
}

func wireGuardCensusKey(root string, scope domain.InventoryObservationScope, source domain.InventorySource) string {
	return wireGuardCensusPrefix(root, scope.TenantID) + digestBytes([]byte(inventoryKeys(root, scope, source).current))
}

func projectWireGuardCensus(o domain.InventoryObservation, signer domain.NodeRecoverySigner, boot inventoryNodeBootRecord) []byte {
	started := boot.time()
	if boot.BootID != o.BootID {
		started, _ = time.Parse(time.RFC3339Nano, o.ObservedAt)
	}
	record := wireGuardCensusRecord{Scope: o.Scope, Source: o.Source, Epoch: o.AuthorityEpoch, Generation: o.AuthorityGeneration,
		Signer: signer.PublicKey, BootID: o.BootID, BootStartedAt: started, Peers: make(map[string][]string)}
	for _, item := range o.Snapshot.Interfaces {
		if item.WireGuard == nil {
			continue
		}
		w := item.WireGuard
		for _, peer := range w.Peers {
			record.Peers[w.LocalKeyDigest] = append(record.Peers[w.LocalKeyDigest], peer.PublicKeyDigest)
		}
	}
	for key, peers := range record.Peers {
		slices.Sort(peers)
		record.Peers[key] = slices.Compact(peers)
	}
	raw, _ := json.Marshal(record)
	return raw
}

// wireGuardCensus maps a pair of configured public-key digests to the nodes
// that reported it. No information about other nodes is returned to clients.
type wireGuardCensus map[[2]string]map[string]bool

func (s *Store) wireGuardCensus(tenant string, indexed, enrollments map[string]*mvccpb.KeyValue) (wireGuardCensus, error) {
	var records []wireGuardCensusRecord
	latest := make(map[domain.NodeRecoveryScope]wireGuardCensusRecord)
	for key, row := range indexed {
		var raw wireGuardCensusRecord
		if !durableAuthRecord(row, maxInventoryObservation) || json.Unmarshal(row.Value, &raw) != nil ||
			raw.Scope.TenantID != tenant || !raw.Scope.Valid() || !raw.Source.Valid() ||
			!domain.ValidInventoryBootID(raw.BootID) || raw.BootStartedAt.IsZero() ||
			key != wireGuardCensusKey(s.root, raw.Scope, raw.Source) {
			return nil, ErrInventoryState
		}
		canonical, err := json.Marshal(raw)
		if err != nil || !bytes.Equal(canonical, row.Value) {
			return nil, ErrInventoryState
		}
		if raw.Epoch != s.writer.head.Epoch || raw.Generation != s.writer.head.Generation {
			continue
		}
		scope := raw.Scope.NodeRecoveryScope
		signer, known := s.writer.head.routedSigner(scope)
		if !known {
			id, ok := strings.CutPrefix(scope.NodeID, "node-")
			if !ok || !domain.ValidNodeEnrollmentID(id) {
				continue
			}
			row := enrollments[nodeEnrollmentKey(s.root, tenant, id)]
			if row == nil {
				continue
			}
			enrolled, err := decodeNodeEnrollment(row, tenant, id)
			if err != nil {
				return nil, err
			}
			if enrolled.Scope != scope || enrolled.Disabled || enrolled.CurrentCertificate == nil ||
				enrolled.Authority != s.IdentityAuthority() || !enrolled.Spec.Platform.AcceptsSource(raw.Source.Kind) {
				continue
			}
			signer = enrolled.ReceiptSigner()
		}
		if signer.PublicKey != raw.Signer {
			continue
		}
		records = append(records, raw)
		if prior := latest[scope]; raw.BootStartedAt.After(prior.BootStartedAt) {
			latest[scope] = raw
		}
	}
	out := make(wireGuardCensus)
	for _, record := range records {
		if record.BootID != latest[record.Scope.NodeRecoveryScope].BootID {
			continue
		}
		for key, peers := range record.Peers {
			for _, peer := range peers {
				if key == peer || !validDigest(key) || !validDigest(peer) {
					return nil, ErrInventoryState
				}
				pair := [2]string{key, peer}
				if out[pair] == nil {
					out[pair] = make(map[string]bool)
				}
				out[pair][record.Scope.NodeID] = true
			}
		}
	}
	return out, nil
}

func (c wireGuardCensus) isTransit(o domain.InventoryObservation, client domain.InventoryClient) bool {
	if client.Kind != "wireguard" || len(c) == 0 {
		return false
	}
	peer, err := inventory.WireGuardKeyDigest(client.LocalKey)
	if err != nil {
		return false
	}
	for _, iface := range o.Snapshot.Interfaces {
		if iface.InterfaceID != client.InterfaceID || iface.WireGuard == nil {
			continue
		}
		w := iface.WireGuard
		if !slices.ContainsFunc(w.Peers, func(p domain.InventoryWireGuardPeer) bool { return p.PublicKeyDigest == peer }) {
			return false
		}
		for node := range c[[2]string{peer, w.LocalKeyDigest}] {
			if node != o.Scope.NodeID {
				return true
			}
		}
	}
	return false
}

func (s *Store) pinWireGuardClient(ctx context.Context, o domain.InventoryObservation, client domain.InventoryClient) ([]clientv3.Cmp, error) {
	if client.Kind != "wireguard" {
		return nil, nil
	}
	census := wireGuardCensusPrefix(s.root, o.Scope.TenantID)
	enrolled := nodeEnrollmentPrefix(s.root, o.Scope.TenantID)
	read, err := s.txn(ctx).Then(catalogRangeRead(census), catalogRangeRead(enrolled)).Commit()
	if err != nil {
		return nil, err
	}
	if read == nil || read.Header == nil || read.Header.Revision <= 0 || read.Header.Revision == math.MaxInt64 || len(read.Responses) != 2 {
		return nil, ErrInventoryState
	}
	var size int
	records, err := catalogRangeRows(read.Responses[0].GetResponseRange(), &size)
	if err != nil {
		return nil, err
	}
	identities, err := catalogRangeRows(read.Responses[1].GetResponseRange(), &size)
	if err != nil {
		return nil, err
	}
	peers, err := s.wireGuardCensus(o.Scope.TenantID, records, identities)
	if err != nil {
		return nil, err
	}
	if peers.isTransit(o, client) {
		return nil, domain.ErrInventoryObservation
	}
	next := read.Header.Revision + 1
	return []clientv3.Cmp{clientv3.Compare(clientv3.ModRevision(census), "<", next).WithPrefix(),
		clientv3.Compare(clientv3.ModRevision(enrolled), "<", next).WithPrefix()}, nil
}
