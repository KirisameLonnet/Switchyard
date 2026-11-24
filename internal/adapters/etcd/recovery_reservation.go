package etcd

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"slices"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
)

const recoveryReservationVersion = "switchyard.recovery-reservation.v1"

var ErrRecoveryReservation = errors.New("successor recovery reservation is unavailable or conflicts with existing evidence")

// RecoveryReservation is an independently durable candidate. It confers no
// writer permission and does not modify either restored database.
type RecoveryReservation struct {
	Version                  string             `json:"schemaVersion"`
	AuthorityID              string             `json:"authorityId"`
	RecoveryID               string             `json:"recoveryId"`
	PreviousEpoch            string             `json:"previousEpoch"`
	PreviousHeadDigest       string             `json:"previousIssuedHeadSha256"`
	PreviousClosedRevision   int64              `json:"previousClosedRevision"`
	IntentCheckpointDigest   string             `json:"intentCheckpointSha256"`
	IdentityCheckpointDigest string             `json:"identityCheckpointSha256"`
	NodeEvidence             NodeRecoveryResult `json:"nodeEvidence"`
	NextHead                 WriterHead         `json:"nextHead"`
}

type RecoveryTarget struct {
	Epoch                   string
	IntentRoot              string
	IntentClusterID         uint64
	IntentServerKeys        []string
	WriterCertificateDigest string
}

// ReserveSuccessor compares the actual restored datasets and the current
// signed round before reserving one successor and its globally unique epoch
// in the independent authority. All existing publication fences stay sealed.
func (m *WriterMaintenance) ReserveSuccessor(ctx context.Context, restored *clientv3.Client, identity domain.IdentitySnapshot, recoveryID string, target RecoveryTarget) (RecoveryReservation, error) {
	empty := RecoveryReservation{}
	if !m.checkpointReady(ctx, target.IntentRoot) || restored == nil || !sandboxNodeID(recoveryID) ||
		!sandboxNodeID(target.Epoch) || target.Epoch == m.head.Epoch ||
		m.head.Generation == math.MaxUint64 || target.IntentClusterID == m.head.IntentClusterID {
		return empty, ErrRecoveryReservation
	}
	origin := identity.Origin()
	next := WriterHead{AuthorityID: m.head.AuthorityID, Epoch: target.Epoch, Generation: m.head.Generation + 1,
		State: "maintenance", IntentClusterID: target.IntentClusterID, IntentRoot: target.IntentRoot,
		IntentServerKeys: slices.Clone(target.IntentServerKeys), WriterCertificates: []string{target.WriterCertificateDigest},
		IdentityOrigin: &origin, RecoverySigners: slices.Clone(m.head.RecoverySigners)}
	if !validWriterHead(next, m.authority.clusterID) {
		return empty, ErrRecoveryReservation
	}
	for _, key := range next.IntentServerKeys {
		if slices.Contains(m.head.IntentServerKeys, key) {
			return empty, ErrRecoveryReservation
		}
	}
	for _, cert := range next.WriterCertificates {
		if slices.Contains(m.head.WriterCertificates, cert) {
			return empty, ErrRecoveryReservation
		}
	}
	checkpoint, err := m.CompareRestoredCheckpoint(ctx, restored, next.IntentRoot, next.IntentClusterID)
	if err != nil {
		return empty, err
	}
	identityCheckpoint, err := m.CompareIdentityCheckpoint(ctx, next.IntentRoot, identity)
	if err != nil {
		return empty, err
	}
	nodeEvidence, conditions, err := m.confirmNodeRecovery(ctx, next.IntentRoot, recoveryID)
	if err != nil {
		return empty, err
	}
	if nodeEvidence.CheckpointDigest != checkpoint.StateDigest || identityCheckpoint.IntentDigest != checkpoint.StateDigest {
		return empty, ErrRecoveryReservation
	}
	pair, pairErr := json.Marshal(identityCheckpoint)
	nodes, nodeErr := json.Marshal(nodeEvidence)
	if pairErr != nil || nodeErr != nil {
		return empty, ErrRecoveryReservation
	}
	reservation := RecoveryReservation{Version: recoveryReservationVersion, AuthorityID: m.head.AuthorityID,
		RecoveryID: recoveryID, PreviousEpoch: m.head.Epoch, PreviousHeadDigest: m.digest, PreviousClosedRevision: m.revision,
		IntentCheckpointDigest: checkpoint.StateDigest, IdentityCheckpointDigest: digestBytes(pair), NodeEvidence: nodeEvidence, NextHead: next}
	raw, err := json.Marshal(reservation)
	if err != nil || len(raw) > 64<<10 {
		return empty, ErrRecoveryReservation
	}
	base := m.roundKey(recoveryID)
	verified := base + "/verified"
	identityKey := m.identityCheckpointKey()
	issued := writerEpochKey(m.authority.key, next.Epoch)
	conditions = append(conditions,
		clientv3.Compare(clientv3.Version(identityKey), "=", 1),
		clientv3.Compare(clientv3.Value(identityKey), "=", string(pair)),
		clientv3.Compare(clientv3.LeaseValue(identityKey), "=", 0),
		clientv3.Compare(clientv3.Version(verified), "=", 1),
		clientv3.Compare(clientv3.Value(verified), "=", string(nodes)),
		clientv3.Compare(clientv3.LeaseValue(verified), "=", 0),
		clientv3.Compare(clientv3.Version(issued), "=", 0))
	if err := m.putSuccessorReservation(ctx, conditions, reservation, string(raw)); err != nil {
		return empty, err
	}
	return reservation, nil
}

func (m *WriterMaintenance) putSuccessorReservation(ctx context.Context, conditions []clientv3.Cmp, reservation RecoveryReservation, raw string) error {
	head := m.authority.key
	key := head + "/successors/" + component(reservation.PreviousEpoch)
	epoch := head + "/reserved-epochs/" + component(reservation.NextHead.Epoch)
	value := digestBytes([]byte(raw))
	create := append(slices.Clone(conditions),
		clientv3.Compare(clientv3.Version(key), "=", 0), clientv3.Compare(clientv3.Version(epoch), "=", 0))
	reply, err := m.authority.client.Txn(ctx).If(create...).Then(clientv3.OpPut(key, raw), clientv3.OpPut(epoch, value)).Commit()
	if err != nil || reply == nil || reply.Header == nil || reply.Header.ClusterId != m.authority.clusterID {
		return ErrRecoveryReservation
	}
	if reply.Succeeded {
		return nil
	}
	records, err := m.readRecoveryEntries(ctx, conditions, clientv3.OpGet(key), clientv3.OpGet(epoch))
	if err != nil || !durableAuthRecord(records[0], 64<<10) || !immutableKV(records[0]) ||
		!durableAuthRecord(records[1], 64) || !immutableKV(records[1]) || records[0].CreateRevision != records[1].CreateRevision ||
		string(records[0].Value) != raw || string(records[1].Value) != value {
		return ErrRecoveryReservation
	}
	return nil
}
