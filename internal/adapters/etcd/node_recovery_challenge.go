package etcd

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"strings"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
)

const maxRecoveryScopes = 32
const nodeRecoveryRoundVersion = "switchyard.node-recovery-round.v1"

var ErrNodeRecovery = errors.New("node recovery round or expected scope is unavailable")
var ErrNodeRecoveryMissing = errors.New("node recovery receipts are incomplete")

type NodeRecoveryRound struct {
	Version          string                         `json:"schemaVersion"`
	AuthorityID      string                         `json:"authorityId"`
	Epoch            string                         `json:"authorityEpoch"`
	RecoveryID       string                         `json:"recoveryId"`
	PreviousID       string                         `json:"previousRecoveryId"`
	CheckpointDigest string                         `json:"checkpointSha256"`
	Challenges       []domain.NodeRecoveryChallenge `json:"challenges"`
}

func scopedRecoveryKey(scope domain.NodeRecoveryScope) string {
	return component(scope.TenantID) + "/" + component(scope.NodeID) + "/" + component(scope.NamespaceID)
}

func validRecoverySigners(signers []domain.NodeRecoverySigner) bool {
	if len(signers) > maxRecoveryScopes {
		return false
	}
	for i, signer := range signers {
		s := signer.Scope
		if !sandboxNodeID(s.TenantID) || !sandboxNodeID(s.NodeID) || !sandboxNodeID(s.NamespaceID) ||
			i > 0 && scopedRecoveryKey(signers[i-1].Scope) >= scopedRecoveryKey(s) {
			return false
		}
		if _, _, err := domain.NodeRecoveryPublicKey(signer.PublicKey); err != nil {
			return false
		}
	}
	return true
}

func (m *WriterMaintenance) recoverySigner(scope domain.NodeRecoveryScope) (domain.NodeRecoverySigner, bool) {
	for _, signer := range m.head.RecoverySigners {
		if signer.Scope == scope {
			return signer, true
		}
	}
	return domain.NodeRecoverySigner{}, false
}

func (m *WriterMaintenance) recoveryPrefix() string {
	return m.authority.key + "/node-recovery/" + component(m.head.Epoch) + "/"
}

func (m *WriterMaintenance) roundKey(id string) string {
	return m.recoveryPrefix() + "rounds/" + component(id)
}

func nodeChallengeKey(roundKey string, scope domain.NodeRecoveryScope) string {
	return roundKey + "/challenge/" + scopedRecoveryKey(scope)
}

func nodeReceiptKey(roundKey string, scope domain.NodeRecoveryScope) string {
	return roundKey + "/receipt/" + scopedRecoveryKey(scope)
}

// PrepareNodeRecovery pins the assigned node set observed in the exact sealed
// intent snapshot. A replacement requires the expected preceding recovery ID.
func (m *WriterMaintenance) PrepareNodeRecovery(ctx context.Context, intent *clientv3.Client, root, id, previous string) (NodeRecoveryRound, error) {
	empty := NodeRecoveryRound{}
	if intent == nil || !sandboxNodeID(id) || previous != "" && !sandboxNodeID(previous) || id == previous {
		return empty, ErrNodeRecovery
	}
	checkpoint, err := m.RequireIntentCheckpoint(ctx, root)
	if err != nil {
		return empty, err
	}
	const nodePrefix = "/tenants/"
	round := NodeRecoveryRound{Version: nodeRecoveryRoundVersion, AuthorityID: m.head.AuthorityID, Epoch: m.head.Epoch,
		RecoveryID: id, PreviousID: previous, CheckpointDigest: checkpoint.StateDigest, Challenges: make([]domain.NodeRecoveryChallenge, 0)}
	scan, err := scanCheckpointEntries(ctx, intent, root, checkpoint.IntentID, func(kv *mvccpb.KeyValue) error {
		rest, ok := strings.CutPrefix(string(kv.Key), root+nodePrefix)
		if !ok {
			return nil
		}
		parts := strings.Split(rest, "/")
		if len(parts) != 6 || parts[1] != "nodes" || parts[3] != "namespaces" || parts[5] != "initial-block" {
			return nil
		}
		var permit domain.InitialBlockPermit
		if len(round.Challenges) >= maxRecoveryScopes || !durableAuthRecord(kv, 8<<10) || !immutableKV(kv) ||
			decode(kv.Value, &permit) != nil || string(kv.Key) != blockPermitKey(root, permit.TenantID, permit.NodeID, permit.NamespaceID) {
			return ErrNodeRecovery
		}
		if _, valid := blockPermitExpiry(permit, m.head.Epoch); !valid {
			return ErrNodeRecovery
		}
		signer, found := m.recoverySigner(permit.RecoveryScope())
		if !found {
			return ErrNodeRecovery
		}
		_, digest, err := domain.NodeRecoveryPublicKey(signer.PublicKey)
		if err != nil {
			return err
		}
		round.Challenges = append(round.Challenges, domain.NodeRecoveryChallenge{
			Version: domain.NodeRecoveryProofVersion, AuthorityID: round.AuthorityID, RecoveryID: id,
			CheckpointDigest: round.CheckpointDigest, Permit: permit, SignerDigest: digest,
		})
		return nil
	})
	if err != nil {
		return empty, err
	}
	if scan.revision != checkpoint.ReadRevision || scan.digest != checkpoint.StateDigest || scan.records != checkpoint.Records ||
		scan.mirror != "maintenance:"+checkpoint.HeadDigest {
		return empty, ErrCheckpointMismatch
	}
	if len(round.Challenges) == 0 || len(round.Challenges) != len(m.head.RecoverySigners) {
		return empty, ErrNodeRecoveryMissing
	}
	sort.Slice(round.Challenges, func(i, j int) bool {
		return scopedRecoveryKey(round.Challenges[i].Permit.RecoveryScope()) < scopedRecoveryKey(round.Challenges[j].Permit.RecoveryScope())
	})
	return m.publishRecoveryRound(ctx, checkpoint, round)
}

func (m *WriterMaintenance) publishRecoveryRound(ctx context.Context, checkpoint WriterCheckpoint, round NodeRecoveryRound) (NodeRecoveryRound, error) {
	empty := NodeRecoveryRound{}
	current := m.recoveryPrefix() + "current"
	key := m.roundKey(round.RecoveryID)
	conditions, err := m.sealedCheckpointCAS(checkpoint)
	if err != nil {
		return empty, err
	}
	conditions = append(conditions, clientv3.Compare(clientv3.Version(m.successorKey()), "=", 0))
	if round.PreviousID == "" {
		conditions = append(conditions, clientv3.Compare(clientv3.Version(current), "=", 0))
	} else {
		conditions = append(conditions, clientv3.Compare(clientv3.Value(current), "=", round.PreviousID), clientv3.Compare(clientv3.LeaseValue(current), "=", 0))
	}
	conditions = append(conditions, clientv3.Compare(clientv3.Version(key+"/"), "=", 0).WithPrefix())
	writes := make([]clientv3.Op, 0, len(round.Challenges)+2)
	for i := range round.Challenges {
		var nonce [32]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return empty, ErrNodeRecovery
		}
		challenge := &round.Challenges[i]
		challenge.Nonce = hex.EncodeToString(nonce[:])
		raw, err := json.Marshal(challenge)
		if err != nil {
			return empty, ErrNodeRecovery
		}
		writes = append(writes, clientv3.OpPut(nodeChallengeKey(key, challenge.Permit.RecoveryScope()), string(raw)))
	}
	data, err := json.Marshal(round)
	if err != nil || len(data) > 256<<10 {
		return empty, ErrNodeRecovery
	}
	writes = append(writes, clientv3.OpPut(key+"/manifest", string(data)), clientv3.OpPut(current, round.RecoveryID))
	reply, err := m.authority.client.Txn(ctx).If(conditions...).Then(writes...).Commit()
	if err != nil || reply == nil || reply.Header == nil || reply.Header.ClusterId != m.authority.clusterID {
		return empty, ErrNodeRecovery
	}
	if reply.Succeeded {
		return round, nil
	}
	persisted, _, err := m.readRecoveryRound(ctx, checkpoint, round.RecoveryID)
	if err != nil || persisted.PreviousID != round.PreviousID || len(persisted.Challenges) != len(round.Challenges) {
		return empty, ErrNodeRecovery
	}
	for i, stored := range persisted.Challenges {
		proposed := round.Challenges[i]
		proposed.Nonce = stored.Nonce
		if proposed != stored {
			return empty, ErrNodeRecovery
		}
	}
	return persisted, nil
}
