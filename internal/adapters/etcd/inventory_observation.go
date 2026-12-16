package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
)

const maxInventoryObservation = domain.MaxInventorySnapshotBytes + (8 << 10)

var (
	ErrInventorySequence = domain.ErrInventorySequence
	ErrInventoryState    = errors.New("native inventory observation history is inconsistent or unavailable")
)

type inventoryStreamKeys struct {
	current, watermark, bootPrefix string
	nodeBoot, nodeHistory          string
}

func inventoryKeys(root string, scope domain.InventoryObservationScope, source domain.InventorySource) inventoryStreamKeys {
	node := root + "/tenants/" + component(scope.TenantID) + "/nodes/" + component(scope.NodeID) +
		"/namespaces/" + component(scope.NamespaceID)
	prefix := node + "/inventory/" + component(scope.IngressPointID) +
		"/sources/" + component(string(source.Kind)) + "/" + component(source.NativeKey)
	return inventoryStreamKeys{current: prefix + "/current", watermark: prefix + "/watermark", bootPrefix: prefix + "/boots/",
		nodeBoot: node + "/inventory-boot/current", nodeHistory: node + "/inventory-boot/history/"}
}

func (keys inventoryStreamKeys) boot(id string) string { return keys.bootPrefix + component(id) }
func (keys inventoryStreamKeys) nodeBootHistory(id string) string {
	return keys.nodeHistory + component(id)
}

type inventoryBootRecord struct {
	BootID                 string `json:"bootId"`
	PreviousBootID         string `json:"previousBootId,omitempty"`
	FirstObservationDigest string `json:"firstObservationSha256"`
}

type inventoryNodeBootRecord struct {
	inventoryBootRecord
	FirstObservedAt string `json:"firstObservedAt"`
}

func (r inventoryNodeBootRecord) time() time.Time {
	parsed, err := time.Parse(time.RFC3339Nano, r.FirstObservedAt)
	if err != nil || parsed.UTC().Format(time.RFC3339Nano) != r.FirstObservedAt {
		return time.Time{}
	}
	return parsed
}

type inventoryStream struct {
	current    *mvccpb.KeyValue
	wireGuard  *mvccpb.KeyValue
	last       domain.SignedInventoryObservation
	nodeBoot   inventoryNodeBootRecord
	conditions []clientv3.Cmp
}

// RecordInventoryObservation accepts a fully signed native snapshot. The
// caller must supply the node scope established by its authenticated session,
// independently of the envelope. Observation writes never change role data.
func (s *Store) RecordInventoryObservation(ctx context.Context, from domain.NodeRecoveryScope, proof domain.SignedInventoryObservation) error {
	if s == nil || s.writer == nil || ctx == nil {
		return ErrWriterClosed
	}
	signer, found := s.writer.head.routedSigner(from)
	if !found {
		return domain.ErrInventoryObservation
	}
	return s.recordInventoryObservation(ctx, signer, proof, nil)
}

func (s *Store) RecordEnrolledInventoryObservation(ctx context.Context, certificateSHA256 string, proof domain.SignedInventoryObservation) error {
	record, checks, err := s.servedEnrollmentForCertificate(ctx, certificateSHA256)
	if err != nil {
		return err
	}
	if record.CurrentCertificate.SHA256() != certificateSHA256 || !record.Spec.Platform.AcceptsSource(proof.Observation.Source.Kind) {
		return domain.ErrNodeEnrollmentDenied
	}
	return s.recordInventoryObservation(ctx, record.ReceiptSigner(), proof, checks)
}

func (s *Store) recordInventoryObservation(ctx context.Context, signer domain.NodeRecoverySigner, proof domain.SignedInventoryObservation, identityChecks []clientv3.Cmp) error {
	head, obs := s.writer.head, proof.Observation
	if signer.Scope != obs.Scope.NodeRecoveryScope || !inventoryActiveEpoch(obs, head) ||
		proof.Verify(head.AuthorityID, signer) != nil {
		return domain.ErrInventoryObservation
	}
	raw, err := json.Marshal(proof)
	if err != nil || len(raw) > maxInventoryObservation {
		return domain.ErrInventoryObservation
	}
	keys := inventoryKeys(s.root, obs.Scope, obs.Source)
	for attempt := 0; attempt < 3; attempt++ {
		stream, err := s.readInventoryStream(ctx, keys, obs.Scope, obs.Source, signer)
		if err != nil {
			// An intervening writer may have legitimately replaced the
			// current proof while the previous boot record was being read.
			if errors.Is(err, errInventoryCAS) {
				continue
			}
			return err
		}
		stream.conditions = append(stream.conditions, identityChecks...)
		if stream.current != nil && stream.nodeBoot.BootID == obs.BootID && bytes.Equal(stream.current.Value, raw) {
			// Even a read-only ACK must use the active writer fence. A
			// retired controller cannot acknowledge through an old cache.
			result, err := s.txn(ctx).If(stream.conditions...).Then(clientv3.OpGet(keys.current)).Commit()
			if err != nil {
				return err
			}
			if !result.Succeeded {
				continue
			}
			return nil // exact canonical retry, with no timestamp refresh
		}
		if !obs.FreshAt(time.Now()) || !inventoryFollows(obs, stream) {
			return ErrInventorySequence
		}
		digest := digestBytes(raw)
		writes := []clientv3.Op{clientv3.OpPut(keys.current, string(raw)), clientv3.OpPut(keys.watermark, digest)}
		wireGuard := projectWireGuardCensus(obs, signer, stream.nodeBoot)
		if stream.wireGuard == nil || !bytes.Equal(stream.wireGuard.Value, wireGuard) {
			key := wireGuardCensusKey(s.root, obs.Scope, obs.Source)
			writes = append(writes, clientv3.OpPut(key, string(wireGuard)))
		}
		marker := inventoryBootRecord{BootID: obs.BootID, PreviousBootID: obs.PreviousBootID, FirstObservationDigest: digest}
		if stream.current == nil || obs.BootID != stream.last.Observation.BootID {
			boot := keys.boot(obs.BootID)
			encoded, err := json.Marshal(marker)
			if err != nil {
				return domain.ErrInventoryObservation
			}
			stream.conditions = append(stream.conditions, clientv3.Compare(clientv3.Version(boot), "=", 0))
			writes = append(writes, clientv3.OpPut(boot, string(encoded)))
		}
		if obs.BootID != stream.nodeBoot.BootID {
			archived := keys.nodeBootHistory(obs.BootID)
			encoded, err := json.Marshal(inventoryNodeBootRecord{inventoryBootRecord: marker, FirstObservedAt: obs.ObservedAt})
			if err != nil {
				return domain.ErrInventoryObservation
			}
			stream.conditions = append(stream.conditions, clientv3.Compare(clientv3.Version(archived), "=", 0))
			writes = append(writes, clientv3.OpPut(keys.nodeBoot, string(encoded)), clientv3.OpPut(archived, string(encoded)))
		}
		saved, err := s.txn(ctx).If(stream.conditions...).Then(writes...).Commit()
		if err != nil {
			return err
		}
		if saved.Succeeded {
			return nil
		}
	}
	return ErrInventorySequence
}

var errInventoryCAS = errors.New("inventory stream changed during read")

func (s *Store) readInventoryStream(ctx context.Context, keys inventoryStreamKeys, scope domain.InventoryObservationScope,
	source domain.InventorySource, signer domain.NodeRecoverySigner) (inventoryStream, error) {
	var empty inventoryStream
	reply, err := s.txn(ctx).Then(clientv3.OpGet(keys.current), clientv3.OpGet(keys.watermark), clientv3.OpGet(keys.nodeBoot),
		clientv3.OpGet(keys.bootPrefix, clientv3.WithPrefix(), clientv3.WithLimit(1), clientv3.WithKeysOnly()),
		clientv3.OpGet(keys.nodeHistory, clientv3.WithPrefix(), clientv3.WithLimit(1), clientv3.WithKeysOnly()),
		clientv3.OpGet(wireGuardCensusKey(s.root, scope, source))).Commit()
	if err != nil {
		return empty, err
	}
	rows, err := transactionReads(reply.Responses, 6)
	if err != nil {
		return empty, ErrInventoryState
	}
	current, watermark, node := rows[0], rows[1], rows[2]
	conditions := []clientv3.Cmp{recordCondition(keys.current, current), recordCondition(keys.watermark, watermark), recordCondition(keys.nodeBoot, node)}
	if current == nil && (watermark != nil || rows[3] != nil) || node == nil && (current != nil || rows[4] != nil) {
		return empty, ErrInventoryState
	}
	if current == nil {
		conditions = append(conditions, clientv3.Compare(clientv3.Version(keys.bootPrefix), "=", 0).WithPrefix())
	}
	if node == nil {
		conditions = append(conditions, clientv3.Compare(clientv3.Version(keys.nodeHistory), "=", 0).WithPrefix())
		return inventoryStream{conditions: conditions}, nil
	}
	nodeBoot, valid := decodeInventoryNodeBoot(node)
	if !valid || rows[4] == nil {
		return empty, ErrInventoryState
	}
	currentNodeHistory := keys.nodeBootHistory(nodeBoot.BootID)
	reads := []clientv3.Op{clientv3.OpGet(currentNodeHistory)}
	var last domain.SignedInventoryObservation
	var streamBoot string
	if current != nil {
		last, valid = decodeInventoryCurrent(current, watermark, s.writer.head, scope, source, signer)
		if !valid || rows[3] == nil {
			return empty, ErrInventoryState
		}
		streamBoot = keys.boot(last.Observation.BootID)
		reads = append(reads, clientv3.OpGet(streamBoot))
	}
	bootReply, err := s.txn(ctx).If(conditions...).Then(reads...).Commit()
	if err != nil {
		return empty, err
	}
	if !bootReply.Succeeded {
		return empty, errInventoryCAS
	}
	bootRows, err := transactionReads(bootReply.Responses, len(reads))
	if err != nil || !validInventoryNodeBootHistory(bootRows[0], node) {
		return empty, ErrInventoryState
	}
	conditions = append(conditions, recordCondition(currentNodeHistory, bootRows[0]))
	if current != nil {
		if !validInventoryBoot(bootRows[1], current, last.Observation) {
			return empty, ErrInventoryState
		}
		conditions = append(conditions, recordCondition(streamBoot, bootRows[1]))
	}
	return inventoryStream{current: current, wireGuard: rows[5], last: last, nodeBoot: nodeBoot, conditions: conditions}, nil
}

func decodeInventoryNodeBoot(row *mvccpb.KeyValue) (inventoryNodeBootRecord, bool) {
	var boot inventoryNodeBootRecord
	if !durableAuthRecord(row, 512) || json.Unmarshal(row.Value, &boot) != nil || boot.time().IsZero() ||
		!domain.ValidInventoryBootID(boot.BootID) || boot.PreviousBootID != "" &&
		(boot.PreviousBootID == boot.BootID || !domain.ValidInventoryBootID(boot.PreviousBootID)) ||
		!validDigest(boot.FirstObservationDigest) {
		return boot, false
	}
	canonical, err := json.Marshal(boot)
	return boot, err == nil && bytes.Equal(canonical, row.Value)
}

func validInventoryNodeBootHistory(history, current *mvccpb.KeyValue) bool {
	return immutableKV(history) && durableAuthRecord(history, 512) &&
		history.ModRevision == current.ModRevision && bytes.Equal(history.Value, current.Value)
}

func decodeInventoryCurrent(current, watermark *mvccpb.KeyValue, head WriterHead, scope domain.InventoryObservationScope,
	source domain.InventorySource, signer domain.NodeRecoverySigner) (domain.SignedInventoryObservation, bool) {
	var proof domain.SignedInventoryObservation
	if !durableAuthRecord(current, maxInventoryObservation) || !durableAuthRecord(watermark, 64) ||
		current.ModRevision != watermark.ModRevision || current.CreateRevision != watermark.CreateRevision ||
		digestBytes(current.Value) != string(watermark.Value) || json.Unmarshal(current.Value, &proof) != nil ||
		proof.Verify(head.AuthorityID, signer) != nil {
		return proof, false
	}
	obs := proof.Observation
	canonical, err := json.Marshal(proof)
	return proof, err == nil && bytes.Equal(canonical, current.Value) && obs.Scope == scope && obs.Source == source &&
		(inventoryActiveEpoch(obs, head) || obs.AuthorityGeneration < head.Generation && obs.AuthorityEpoch != head.Epoch)
}

func validInventoryBoot(marker, current *mvccpb.KeyValue, observed domain.InventoryObservation) bool {
	var recorded inventoryBootRecord
	if !immutableKV(marker) || !durableAuthRecord(marker, 512) ||
		json.Unmarshal(marker.Value, &recorded) != nil || recorded.BootID != observed.BootID ||
		recorded.PreviousBootID != observed.PreviousBootID || !validDigest(recorded.FirstObservationDigest) {
		return false
	}
	canonical, err := json.Marshal(recorded)
	if err != nil || !bytes.Equal(canonical, marker.Value) {
		return false
	}
	if observed.Sequence == 1 {
		return marker.ModRevision == current.ModRevision && recorded.FirstObservationDigest == digestBytes(current.Value)
	}
	return marker.ModRevision < current.ModRevision
}

func inventoryFollows(next domain.InventoryObservation, stream inventoryStream) bool {
	boot := stream.nodeBoot
	switch {
	case boot.BootID == "":
		if next.Sequence != 1 || next.PreviousBootID != "" {
			return false
		}
	case boot.BootID != next.BootID:
		if next.Sequence != 1 || next.PreviousBootID != boot.BootID || !next.Time().After(boot.time()) {
			return false
		}
	case next.PreviousBootID != boot.PreviousBootID:
		return false
	}
	if stream.current == nil {
		return next.Sequence == 1
	}
	old := stream.last.Observation
	if !next.Time().After(old.Time()) {
		return false
	}
	if next.BootID == old.BootID {
		return next.Sequence > old.Sequence
	}
	return next.Sequence == 1
}

func inventoryActiveEpoch(obs domain.InventoryObservation, head WriterHead) bool {
	return obs.AuthorityEpoch == head.Epoch && obs.AuthorityGeneration == head.Generation
}

// LookupInventoryObservation returns the last comparable signed observation.
// Missing or inconsistent state is unknown and can never imply offline. A
// prior authority generation can only return stale, and only with a signer
// that still verifies its snapshot. A public caller needs a separate read
// authorization decision before this storage method is invoked.
func (s *Store) LookupInventoryObservation(ctx context.Context, scope domain.InventoryObservationScope, source domain.InventorySource) (domain.InventoryObservationView, error) {
	unknown := domain.InventoryObservationView{Freshness: domain.InventoryUnknown}
	if s == nil || s.writer == nil || ctx == nil {
		return unknown, ErrWriterClosed
	}
	if !scope.Valid() || !source.Valid() {
		return unknown, domain.ErrInventoryObservation
	}
	signer, checks, active, err := s.inventoryObservationSigner(ctx, scope.NodeRecoveryScope)
	if errors.Is(err, domain.ErrNodeEnrollmentDenied) {
		return unknown, domain.ErrInventoryObservation
	}
	if err != nil {
		return unknown, err
	}
	keys := inventoryKeys(s.root, scope, source)
	stream, err := s.readInventoryStream(ctx, keys, scope, source, signer)
	if err != nil || stream.current == nil {
		return unknown, err
	}
	if len(checks) != 0 {
		reply, err := s.txn(ctx).If(append(checks, stream.conditions...)...).Then(clientv3.OpGet(keys.current)).Commit()
		if err != nil {
			return unknown, err
		}
		if !reply.Succeeded {
			return unknown, errInventoryCAS
		}
	}
	result := domain.InventoryObservationView{Freshness: domain.InventoryStale, LastObservation: &stream.last}
	if active && stream.nodeBoot.BootID == stream.last.Observation.BootID && inventoryActiveEpoch(stream.last.Observation, s.writer.head) &&
		stream.last.Observation.FreshAt(time.Now()) {
		result.Freshness = domain.InventoryFresh
	}
	return result, nil
}
