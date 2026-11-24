package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"slices"

	"go.etcd.io/etcd/api/v3/v3rpc/rpctypes"
	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const recoveryActivationVersion = "switchyard.recovery-activation.v1"

var ErrRecoveryActivation = errors.New("recovery activation is unavailable or the exact preparation is incomplete")
var ErrRecoveryWriterPermission = errors.New("recovered runtime credential can write the authority mirror or its permissions are unknown")

type RecoveryActivation struct {
	Version           string `json:"schemaVersion"`
	AuthorityID       string `json:"authorityId"`
	RecoveryID        string `json:"recoveryId"`
	PreviousEpoch     string `json:"previousEpoch"`
	NextEpoch         string `json:"nextEpoch"`
	Generation        uint64 `json:"generation"`
	HeadDigest        string `json:"headSha256"`
	ReservationDigest string `json:"reservationSha256"`
	StagedIntent      string `json:"stagedIntentSha256"`
	NodeEvidence      string `json:"nodeEvidenceSha256"`
}

type preparedActivation struct {
	result     RecoveryActivation
	head       string
	raw        string
	conditions []clientv3.Cmp
	scan       checkpointScan
}

// CheckRecoveredRuntimeWriter makes a non-executing authorization probe. A
// runtime credential must read the mirror and be denied permission to write
// it, even if the proposed write itself could never run.
func CheckRecoveredRuntimeWriter(ctx context.Context, client *clientv3.Client, root string, clusterID uint64) error {
	if client == nil || !validAuthorityPath(root) || clusterID == 0 {
		return ErrRecoveryWriterPermission
	}
	key := writerHeadKey(root)
	reply, err := client.Get(ctx, key)
	if err != nil || reply == nil || reply.Header == nil || reply.Header.ClusterId != clusterID ||
		len(reply.Kvs) != 1 || !durableAuthRecord(reply.Kvs[0], 256) {
		return ErrRecoveryWriterPermission
	}
	_, err = client.Txn(ctx).If(clientv3.Compare(clientv3.Version(key), "<", 0)).
		Then(clientv3.OpPut(key, string(reply.Kvs[0].Value))).Commit()
	if !errors.Is(err, rpctypes.ErrPermissionDenied) && status.Code(err) != codes.PermissionDenied {
		return ErrRecoveryWriterPermission
	}
	return nil
}

// StageRecoveredWriter prepares the new mirror while the independent head
// remains sealed. Only the separately verified proposal can be resumed.
func (p *PendingGrantRecovery) StageRecoveredWriter(ctx context.Context, restored *clientv3.Client, verify func(context.Context) error) (RecoveryActivation, error) {
	empty := RecoveryActivation{}
	if verify == nil {
		return empty, ErrRecoveryActivation
	}
	prepared, err := p.readActivation(ctx, restored, true)
	if err != nil {
		return empty, err
	}
	if err := verify(ctx); err != nil {
		return empty, err
	}
	if err := p.maintenance.putRecoveryEvidence(ctx, prepared.conditions, p.activationKey(), prepared.raw, 4<<10); err != nil {
		return empty, ErrRecoveryActivation
	}
	if prepared.scan.mirror != prepared.result.HeadDigest {
		if err := p.prepareWriterMirror(ctx, restored, prepared); err != nil {
			return empty, err
		}
	}
	return prepared.result, nil
}

func (p *PendingGrantRecovery) prepareWriterMirror(ctx context.Context, restored *clientv3.Client, prepared preparedActivation) error {
	key := writerHeadKey(p.Reservation.NextHead.IntentRoot)
	if prepared.scan.revision >= math.MaxInt64 || p.Check(ctx) != nil {
		return ErrRecoveryActivation
	}
	prefix := p.Reservation.NextHead.IntentRoot + "/"
	reply, err := restored.Txn(ctx).If(
		clientv3.Compare(clientv3.ModRevision(key), "=", prepared.scan.mirrorRev),
		clientv3.Compare(clientv3.Value(key), "=", prepared.scan.mirror),
		clientv3.Compare(clientv3.LeaseValue(key), "=", 0),
		clientv3.Compare(clientv3.ModRevision(prefix), "<", prepared.scan.revision+1).WithPrefix()).
		Then(clientv3.OpPut(key, prepared.result.HeadDigest)).Commit()
	if err != nil || reply == nil || reply.Header == nil || reply.Header.ClusterId != p.Reservation.NextHead.IntentClusterID || !reply.Succeeded {
		return ErrRecoveryActivation
	}
	return nil
}

// ActivateRecovery opens the independent write boundary after the exact
// candidate mirror is durable and all independent evidence is still valid.
func (p *PendingGrantRecovery) ActivateRecovery(ctx context.Context, restored *clientv3.Client, verify func(context.Context) error) (RecoveryActivation, error) {
	empty := RecoveryActivation{}
	if verify == nil {
		return empty, ErrRecoveryActivation
	}
	prepared, err := p.readActivation(ctx, restored, false)
	if err != nil {
		return empty, err
	}
	if prepared.scan.mirror != prepared.result.HeadDigest {
		return empty, ErrRecoveryActivation
	}
	if err := verify(ctx); err != nil {
		return empty, err
	}
	// Re-read the cross-store mirror and sealed contents after the external
	// identity checks, before committing the independent activation.
	final, remaining, err := p.readRestoredGrantFences(ctx, restored, prepared.result.HeadDigest)
	if err != nil || len(remaining) != 0 || final.mirror != prepared.result.HeadDigest ||
		final.mirrorRev != prepared.scan.mirrorRev || final.actualDigest != prepared.result.StagedIntent {
		return empty, ErrRecoveryActivation
	}
	m := p.maintenance
	completed := m.successorKey() + "/activated"
	conditions := append(prepared.conditions, clientv3.Compare(clientv3.Version(completed), "=", 0))
	issued := writerEpochKey(m.authority.key, prepared.result.NextEpoch)
	reply, err := m.authority.client.Txn(ctx).If(conditions...).Then(clientv3.OpPut(m.authority.key, prepared.head),
		clientv3.OpPut(issued, prepared.result.HeadDigest), clientv3.OpPut(completed, prepared.raw)).Commit()
	if err != nil || reply == nil || reply.Header == nil || reply.Header.ClusterId != m.authority.clusterID || !reply.Succeeded {
		return empty, ErrRecoveryActivation
	}
	return prepared.result, nil
}

func (p *PendingGrantRecovery) activationKey() string {
	return p.maintenance.successorKey() + "/activation-proposal"
}

func (p *PendingGrantRecovery) readActivation(ctx context.Context, restored *clientv3.Client, mayPrepare bool) (preparedActivation, error) {
	empty := preparedActivation{}
	if p == nil || p.maintenance == nil || len(p.maintenance.head.KratosServerKeys) == 0 {
		return empty, ErrRecoveryActivation
	}
	m := p.maintenance
	head := p.Reservation.NextHead
	head.State = "active"
	headRaw, err := json.Marshal(head)
	if err != nil || len(headRaw) > 16<<10 || !validWriterHead(head, m.authority.clusterID) {
		return empty, ErrRecoveryActivation
	}
	digest := digestBytes(headRaw)
	key := p.activationKey()
	prepared, err := m.readRecoveryEntries(ctx, p.conditions, clientv3.OpGet(key))
	if err != nil {
		return empty, ErrRecoveryActivation
	}
	acceptedMirror := ""
	record := prepared[0]
	if record != nil {
		if !durableAuthRecord(record, 4<<10) || !immutableKV(record) {
			return empty, ErrRecoveryActivation
		}
		acceptedMirror = digest
	} else if !mayPrepare {
		return empty, ErrRecoveryActivation
	}
	nodes, conditions, err := p.confirmNodeTakeover(ctx, restored, acceptedMirror)
	if err != nil {
		return empty, err
	}
	result := RecoveryActivation{Version: recoveryActivationVersion, AuthorityID: head.AuthorityID, RecoveryID: p.Reservation.RecoveryID,
		PreviousEpoch: p.Reservation.PreviousEpoch, NextEpoch: head.Epoch, Generation: head.Generation, HeadDigest: digest,
		ReservationDigest: p.Grants.ReservationDigest, StagedIntent: nodes.StagedIntent, NodeEvidence: nodes.EvidenceDigest}
	raw, err := json.Marshal(result)
	if err != nil || record != nil && !bytes.Equal(record.Value, raw) {
		return empty, ErrRecoveryActivation
	}
	nodeKey := m.takeoverPrefix() + "verified"
	confirmed, err := m.readRecoveryEntries(ctx, conditions, clientv3.OpGet(nodeKey))
	nodeRaw, marshalErr := json.Marshal(nodes)
	if err != nil || marshalErr != nil || !durableAuthRecord(confirmed[0], 4<<10) || !immutableKV(confirmed[0]) ||
		!bytes.Equal(confirmed[0].Value, nodeRaw) {
		return empty, ErrRecoveryActivation
	}
	conditions = append(conditions, recordCondition(nodeKey, confirmed[0]))
	if record != nil {
		conditions = append(conditions, recordCondition(key, record))
	}
	scan, remaining, err := p.readRestoredGrantFences(ctx, restored, acceptedMirror)
	if err != nil || len(remaining) != 0 || scan.actualDigest != result.StagedIntent {
		return empty, ErrRecoveryActivation
	}
	return preparedActivation{result: result, head: string(headRaw), raw: string(raw), conditions: conditions, scan: scan}, nil
}

// ReadCompletedRecovery replays an issued result using a new fenced runtime
// connection. The active authority, mirror and durable issuance must match.
func (s *Store) ReadCompletedRecovery(ctx context.Context, oldEpoch, recoveryID string, target RecoveryTarget) (RecoveryActivation, error) {
	empty := RecoveryActivation{}
	if s == nil || s.writer == nil || !sandboxNodeID(oldEpoch) || !sandboxNodeID(recoveryID) || oldEpoch == target.Epoch {
		return empty, ErrRecoveryActivation
	}
	f := s.writer
	if f.head.Epoch != target.Epoch || f.head.IntentClusterID != target.IntentClusterID || f.head.IntentRoot != target.IntentRoot ||
		!slices.Equal(f.head.IntentServerKeys, target.IntentServerKeys) || !slices.Equal(f.head.KratosServerKeys, target.KratosServerKeys) ||
		!slices.Contains(f.head.WriterCertificates, target.WriterCertificateDigest) {
		return empty, ErrRecoveryActivation
	}
	key := f.key + "/successors/" + component(oldEpoch) + "/activated"
	reply, err := f.client.Txn(ctx).If(clientv3.Compare(clientv3.ModRevision(f.key), "=", f.revision)).Then(clientv3.OpGet(key)).Commit()
	if err != nil || reply == nil || reply.Header == nil || reply.Header.ClusterId != f.clusterID || !reply.Succeeded {
		return empty, ErrRecoveryActivation
	}
	records, err := transactionReads(reply.Responses, 1)
	var result RecoveryActivation
	if err != nil || !durableAuthRecord(records[0], 4<<10) || !immutableKV(records[0]) || records[0].CreateRevision != f.revision ||
		decode(records[0].Value, &result) != nil || result.Version != recoveryActivationVersion ||
		result.AuthorityID != f.head.AuthorityID || result.PreviousEpoch != oldEpoch || result.RecoveryID != recoveryID ||
		result.NextEpoch != f.head.Epoch || result.Generation != f.head.Generation || result.HeadDigest != f.digest ||
		!validDigest(result.ReservationDigest) || !validDigest(result.StagedIntent) || !validDigest(result.NodeEvidence) {
		return empty, ErrRecoveryActivation
	}
	if _, err := s.txn(ctx).Then(clientv3.OpGet(writerHeadKey(s.root))).Commit(); err != nil {
		return empty, ErrRecoveryActivation
	}
	return result, nil
}
