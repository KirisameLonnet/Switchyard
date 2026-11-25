package etcd

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"slices"

	"go.etcd.io/etcd/api/v3/mvccpb"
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
	KratosServerKeys        []string
	WriterCertificateDigest string
}

// ReserveSuccessor compares the actual restored datasets and the current
// signed round before reserving one successor and its globally unique epoch
// in the independent authority. All existing publication fences stay sealed.
func (m *WriterMaintenance) ReserveSuccessor(ctx context.Context, restored *clientv3.Client, identity domain.IdentitySnapshot, recoveryID string, target RecoveryTarget) (RecoveryReservation, error) {
	verified, err := m.verifySuccessor(ctx, restored, identity, recoveryID, target, nil)
	if err != nil {
		return RecoveryReservation{}, err
	}
	if err := m.putSuccessorReservation(ctx, verified); err != nil {
		return RecoveryReservation{}, err
	}
	return verified.reservation, nil
}

type verifiedSuccessor struct {
	reservation RecoveryReservation
	raw         string
	conditions  []clientv3.Cmp
}

func (m *WriterMaintenance) verifySuccessor(ctx context.Context, restored *clientv3.Client, identity domain.IdentitySnapshot, recoveryID string, target RecoveryTarget, visit func(*mvccpb.KeyValue) error) (verifiedSuccessor, error) {
	empty := verifiedSuccessor{}
	if !m.checkpointReady(ctx, target.IntentRoot) || restored == nil || !sandboxNodeID(recoveryID) ||
		!sandboxNodeID(target.Epoch) || target.Epoch == m.head.Epoch ||
		m.head.Generation == math.MaxUint64 || target.IntentClusterID == m.head.IntentClusterID {
		return empty, ErrRecoveryReservation
	}
	origin := identity.Origin()
	next := WriterHead{AuthorityID: m.head.AuthorityID, Epoch: target.Epoch, Generation: m.head.Generation + 1,
		State: "maintenance", IntentClusterID: target.IntentClusterID, IntentRoot: target.IntentRoot,
		IntentServerKeys: slices.Clone(target.IntentServerKeys), WriterCertificates: []string{target.WriterCertificateDigest},
		IdentityOrigin: &origin, KratosServerKeys: slices.Clone(target.KratosServerKeys), RecoverySigners: slices.Clone(m.head.RecoverySigners),
		RoutedSigners: slices.Clone(m.head.RoutedSigners)}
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
	if !m.recoveryKratosKeysMatch(next.KratosServerKeys) {
		return empty, ErrRecoveryReservation
	}
	checkpoint, err := m.compareRestoredCheckpoint(ctx, restored, next.IntentRoot, next.IntentClusterID, visit)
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
	return verifiedSuccessor{reservation: reservation, raw: string(raw), conditions: conditions}, nil
}

func (m *WriterMaintenance) recoveryKratosKeysMatch(next []string) bool {
	if len(m.head.KratosServerKeys) != 0 && len(next) == 0 {
		return false
	}
	for _, key := range next {
		if slices.Contains(m.head.KratosServerKeys, key) {
			return false
		}
	}
	return true
}

func (m *WriterMaintenance) successorKeys(verified verifiedSuccessor) (string, string) {
	return m.successorKey(),
		m.authority.key + "/reserved-epochs/" + component(verified.reservation.NextHead.Epoch)
}

func (m *WriterMaintenance) successorKey() string {
	return m.authority.key + "/successors/" + component(m.head.Epoch)
}

func (m *WriterMaintenance) putSuccessorReservation(ctx context.Context, verified verifiedSuccessor) error {
	key, epoch := m.successorKeys(verified)
	value := digestBytes([]byte(verified.raw))
	create := append(slices.Clone(verified.conditions),
		clientv3.Compare(clientv3.Version(key), "=", 0), clientv3.Compare(clientv3.Version(epoch), "=", 0))
	reply, err := m.authority.client.Txn(ctx).If(create...).Then(clientv3.OpPut(key, verified.raw), clientv3.OpPut(epoch, value)).Commit()
	if err != nil || reply == nil || reply.Header == nil || reply.Header.ClusterId != m.authority.clusterID {
		return ErrRecoveryReservation
	}
	if reply.Succeeded {
		return nil
	}
	_, err = m.requireSuccessorReservation(ctx, verified)
	return err
}

func (m *WriterMaintenance) requireSuccessorReservation(ctx context.Context, verified verifiedSuccessor) ([]clientv3.Cmp, error) {
	key, epoch := m.successorKeys(verified)
	records, err := m.readRecoveryEntries(ctx, verified.conditions, clientv3.OpGet(key), clientv3.OpGet(epoch))
	if err != nil || !durableAuthRecord(records[0], 64<<10) || !immutableKV(records[0]) ||
		!durableAuthRecord(records[1], 64) || !immutableKV(records[1]) || records[0].CreateRevision != records[1].CreateRevision ||
		records[0].CreateRevision <= verified.reservation.PreviousClosedRevision ||
		string(records[0].Value) != verified.raw || string(records[1].Value) != digestBytes([]byte(verified.raw)) {
		return nil, ErrRecoveryReservation
	}
	return append(slices.Clone(verified.conditions), recordCondition(key, records[0]), recordCondition(epoch, records[1])), nil
}
