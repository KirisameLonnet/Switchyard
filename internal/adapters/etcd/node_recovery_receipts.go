package etcd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
)

const nodeRecoveryResultVersion = "switchyard.node-recovery-result.v1"

type NodeRecoveryResult struct {
	Version          string `json:"schemaVersion"`
	AuthorityID      string `json:"authorityId"`
	Epoch            string `json:"authorityEpoch"`
	RecoveryID       string `json:"recoveryId"`
	CheckpointDigest string `json:"checkpointSha256"`
	ConfirmedScopes  int    `json:"confirmedScopes"`
	EvidenceDigest   string `json:"evidenceSha256"`
}

func (m *WriterMaintenance) activeRoundConditions(checkpoint WriterCheckpoint, id string) ([]clientv3.Cmp, error) {
	if !sandboxNodeID(id) {
		return nil, ErrNodeRecovery
	}
	conditions, err := m.sealedCheckpointCAS(checkpoint)
	if err != nil {
		return nil, err
	}
	current := m.recoveryPrefix() + "current"
	return append(conditions, clientv3.Compare(clientv3.Value(current), "=", id),
		clientv3.Compare(clientv3.LeaseValue(current), "=", 0)), nil
}

func (m *WriterMaintenance) readRecoveryEntries(ctx context.Context, conditions []clientv3.Cmp, ops ...clientv3.Op) ([]*mvccpb.KeyValue, error) {
	reply, err := m.authority.client.Txn(ctx).If(conditions...).Then(ops...).Commit()
	if err != nil || reply == nil || !reply.Succeeded || reply.Header == nil || reply.Header.ClusterId != m.authority.clusterID {
		return nil, ErrNodeRecovery
	}
	return transactionReads(reply.Responses, len(ops))
}

func (m *WriterMaintenance) readRecoveryRound(ctx context.Context, checkpoint WriterCheckpoint, id string) (NodeRecoveryRound, *mvccpb.KeyValue, error) {
	empty := NodeRecoveryRound{}
	conditions, err := m.activeRoundConditions(checkpoint, id)
	if err != nil {
		return empty, nil, err
	}
	current := m.recoveryPrefix() + "current"
	records, err := m.readRecoveryEntries(ctx, conditions, clientv3.OpGet(m.roundKey(id)+"/manifest"), clientv3.OpGet(current))
	var round NodeRecoveryRound
	if err != nil || !durableAuthRecord(records[0], 256<<10) || !immutableKV(records[0]) || records[0].CreateRevision <= m.revision ||
		!durableAuthRecord(records[1], 1024) || records[1].ModRevision != records[0].CreateRevision ||
		decode(records[0].Value, &round) != nil || round.Version != nodeRecoveryRoundVersion || round.AuthorityID != m.head.AuthorityID ||
		round.Epoch != m.head.Epoch || round.RecoveryID != id || round.CheckpointDigest != checkpoint.StateDigest ||
		len(round.Challenges) == 0 || len(round.Challenges) != len(m.head.RecoverySigners) ||
		round.PreviousID == id || round.PreviousID != "" && !sandboxNodeID(round.PreviousID) {
		return empty, nil, ErrNodeRecovery
	}
	for i, challenge := range round.Challenges {
		scope := challenge.Permit.RecoveryScope()
		if !m.validNodeRecoveryChallenge(checkpoint, id, scope, challenge) ||
			i > 0 && scopedRecoveryKey(round.Challenges[i-1].Permit.RecoveryScope()) >= scopedRecoveryKey(scope) {
			return empty, nil, ErrNodeRecovery
		}
	}
	return round, records[0], nil
}

func (m *WriterMaintenance) validNodeRecoveryChallenge(checkpoint WriterCheckpoint, id string, scope domain.NodeRecoveryScope, challenge domain.NodeRecoveryChallenge) bool {
	signer, found := m.recoverySigner(scope)
	if !found || challenge.Permit.RecoveryScope() != scope || challenge.CheckpointDigest != checkpoint.StateDigest ||
		challenge.AuthorityID != m.head.AuthorityID || challenge.RecoveryID != id ||
		challenge.Version != domain.NodeRecoveryProofVersion || !validDigest(challenge.Nonce) {
		return false
	}
	_, digest, err := domain.NodeRecoveryPublicKey(signer.PublicKey)
	_, valid := blockPermitExpiry(challenge.Permit, m.head.Epoch)
	return err == nil && valid && challenge.SignerDigest == digest
}

// ReadNodeRecoveryChallenge needs only the current round ID, the exact
// per-scope challenge key and the existing maintenance read permissions.
func (m *WriterMaintenance) ReadNodeRecoveryChallenge(ctx context.Context, root, id string, permit domain.InitialBlockPermit) (domain.NodeRecoveryChallenge, error) {
	empty := domain.NodeRecoveryChallenge{}
	checkpoint, err := m.RequireIntentCheckpoint(ctx, root)
	if err != nil {
		return empty, err
	}
	conditions, err := m.activeRoundConditions(checkpoint, id)
	if err != nil {
		return empty, err
	}
	scope := permit.RecoveryScope()
	records, err := m.readRecoveryEntries(ctx, conditions, clientv3.OpGet(nodeChallengeKey(m.roundKey(id), scope)),
		clientv3.OpGet(m.recoveryPrefix()+"current"))
	var result domain.NodeRecoveryChallenge
	if err != nil || !durableAuthRecord(records[0], 16<<10) || !immutableKV(records[0]) ||
		!durableAuthRecord(records[1], 1024) || records[1].ModRevision != records[0].CreateRevision ||
		records[0].CreateRevision <= m.revision || decode(records[0].Value, &result) != nil || result.Permit != permit ||
		!m.validNodeRecoveryChallenge(checkpoint, id, scope, result) {
		return empty, ErrNodeRecovery
	}
	return result, nil
}

func (m *WriterMaintenance) RecordNodeRecovery(ctx context.Context, root, id string, proof domain.SignedNodeRecovery) error {
	checkpoint, err := m.RequireIntentCheckpoint(ctx, root)
	if err != nil {
		return err
	}
	round, manifest, err := m.readRecoveryRound(ctx, checkpoint, id)
	if err != nil {
		return err
	}
	scope := proof.Measurement.Challenge.Permit.RecoveryScope()
	var expected domain.NodeRecoveryChallenge
	for _, challenge := range round.Challenges {
		if challenge.Permit.RecoveryScope() == scope {
			expected = challenge
			break
		}
	}
	signer, found := m.recoverySigner(scope)
	if !found || expected.Version == "" || proof.Verify(expected, signer) != nil {
		return domain.ErrNodeRecoveryProof
	}
	data, err := json.Marshal(proof)
	if err != nil || len(data) > 16<<10 {
		return domain.ErrNodeRecoveryProof
	}
	conditions, err := m.activeRoundConditions(checkpoint, id)
	if err != nil {
		return err
	}
	base := m.roundKey(id)
	conditions = append(conditions, recordCondition(base+"/manifest", manifest),
		clientv3.Compare(clientv3.ModRevision(m.recoveryPrefix()+"current"), "=", manifest.CreateRevision))
	challengeKey := nodeChallengeKey(base, scope)
	conditions = append(conditions, clientv3.Compare(clientv3.ModRevision(challengeKey), "=", manifest.ModRevision),
		clientv3.Compare(clientv3.LeaseValue(challengeKey), "=", 0))
	return m.putRecoveryEvidence(ctx, conditions, nodeReceiptKey(base, scope), string(data), 16<<10)
}

// ConfirmNodeRecovery verifies all exact assigned scopes in the active
// round and saves the deterministic aggregate. It cannot issue a new epoch.
func (m *WriterMaintenance) ConfirmNodeRecovery(ctx context.Context, root, id string) (NodeRecoveryResult, error) {
	result, _, err := m.confirmRecoverySources(ctx, root, id)
	return result, err
}

func (m *WriterMaintenance) confirmNodeRecovery(ctx context.Context, root, id string) (NodeRecoveryResult, []clientv3.Cmp, error) {
	empty := NodeRecoveryResult{}
	checkpoint, err := m.RequireIntentCheckpoint(ctx, root)
	if err != nil {
		return empty, nil, err
	}
	round, manifest, err := m.readRecoveryRound(ctx, checkpoint, id)
	if err != nil {
		return empty, nil, err
	}
	conditions, err := m.activeRoundConditions(checkpoint, id)
	if err != nil {
		return empty, nil, err
	}
	base := m.roundKey(id)
	conditions = append(conditions, recordCondition(base+"/manifest", manifest),
		clientv3.Compare(clientv3.ModRevision(m.recoveryPrefix()+"current"), "=", manifest.CreateRevision))
	reads := make([]clientv3.Op, 0, len(round.Challenges))
	for _, challenge := range round.Challenges {
		reads = append(reads, clientv3.OpGet(nodeReceiptKey(base, challenge.Permit.RecoveryScope())))
	}
	entries, err := m.readRecoveryEntries(ctx, conditions, reads...)
	if err != nil {
		return empty, nil, err
	}
	aggregate := sha256.New()
	hashField(aggregate, []byte(nodeRecoveryResultVersion))
	hashField(aggregate, manifest.Value)
	for i, entry := range entries {
		challenge := round.Challenges[i]
		scope := challenge.Permit.RecoveryScope()
		signer, found := m.recoverySigner(scope)
		var proof domain.SignedNodeRecovery
		if entry == nil {
			return empty, nil, ErrNodeRecoveryMissing
		}
		if !found || !durableAuthRecord(entry, 16<<10) || !immutableKV(entry) || entry.CreateRevision <= manifest.CreateRevision ||
			decode(entry.Value, &proof) != nil || proof.Verify(challenge, signer) != nil {
			return empty, nil, domain.ErrNodeRecoveryProof
		}
		key := nodeReceiptKey(base, scope)
		conditions = append(conditions, recordCondition(key, entry), clientv3.Compare(clientv3.LeaseValue(key), "=", 0))
		hashField(aggregate, entry.Value)
	}
	result := NodeRecoveryResult{Version: nodeRecoveryResultVersion, AuthorityID: round.AuthorityID, Epoch: round.Epoch,
		RecoveryID: id, CheckpointDigest: round.CheckpointDigest, ConfirmedScopes: len(entries),
		EvidenceDigest: hex.EncodeToString(aggregate.Sum(nil))}
	raw, err := json.Marshal(result)
	if err != nil {
		return empty, nil, ErrNodeRecovery
	}
	if err := m.putRecoveryEvidence(ctx, conditions, base+"/verified", string(raw), 16<<10); err != nil {
		return empty, nil, err
	}
	conditions = append(conditions, clientv3.Compare(clientv3.Version(base+"/verified"), "=", 1),
		clientv3.Compare(clientv3.Value(base+"/verified"), "=", string(raw)), clientv3.Compare(clientv3.LeaseValue(base+"/verified"), "=", 0))
	return result, conditions, nil
}

func (m *WriterMaintenance) putRecoveryEvidence(ctx context.Context, conditions []clientv3.Cmp, key, value string, limit int) error {
	reply, err := m.authority.client.Txn(ctx).If(append(conditions, clientv3.Compare(clientv3.Version(key), "=", 0))...).
		Then(clientv3.OpPut(key, value)).Commit()
	if err != nil || reply == nil || reply.Header == nil || reply.Header.ClusterId != m.authority.clusterID {
		return ErrNodeRecovery
	}
	if reply.Succeeded {
		return nil
	}
	entries, err := m.readRecoveryEntries(ctx, conditions, clientv3.OpGet(key))
	if err != nil || !durableAuthRecord(entries[0], limit) || !immutableKV(entries[0]) || string(entries[0].Value) != value {
		return ErrNodeRecovery
	}
	return nil
}
