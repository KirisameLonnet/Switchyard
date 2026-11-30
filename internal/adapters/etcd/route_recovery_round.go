package etcd

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
)

const routeRecoveryRoundVersion = "switchyard.route-recovery-round.v1"
const routeRecoveryResultVersion = "switchyard.route-recovery-result.v1"
const routeRecoveryRoundLimit = 512 << 10

type RouteRecoveryRound struct {
	Version          string                          `json:"schemaVersion"`
	RecoveryID       string                          `json:"recoveryId"`
	PreviousID       string                          `json:"previousRecoveryId,omitempty"`
	CheckpointDigest string                          `json:"checkpointSha256"`
	Challenges       []domain.RouteRecoveryChallenge `json:"challenges"`
}

type RouteRecoveryResult struct {
	Version          string `json:"schemaVersion"`
	AuthorityID      string `json:"authorityId"`
	Epoch            string `json:"authorityEpoch"`
	RecoveryID       string `json:"recoveryId"`
	CheckpointDigest string `json:"checkpointSha256"`
	ConfirmedScopes  int    `json:"confirmedScopes"`
	EvidenceDigest   string `json:"evidenceSha256"`
}

func (m *WriterMaintenance) routeRecoveryPrefix() string {
	return m.authority.key + "/route-recovery/" + component(m.head.Epoch) + "/"
}

func (m *WriterMaintenance) routeRecoveryKey(id string) string {
	return m.routeRecoveryPrefix() + "rounds/" + component(id)
}

func (m *WriterMaintenance) routeRoundConditions(checkpoint WriterCheckpoint, id string) ([]clientv3.Cmp, error) {
	if !sandboxNodeID(id) {
		return nil, ErrNodeRecovery
	}
	conditions, err := m.sealedCheckpointCAS(checkpoint)
	if err != nil {
		return nil, err
	}
	current := m.routeRecoveryPrefix() + "current"
	return append(conditions, clientv3.Compare(clientv3.Value(current), "=", id),
		clientv3.Compare(clientv3.LeaseValue(current), "=", 0)), nil
}

// PrepareRouteRecovery closes no native operation and opens no writer. Only
// an exact, fully confirmed, unguarded installed set can receive challenges.
func (m *WriterMaintenance) PrepareRouteRecovery(ctx context.Context, intent *clientv3.Client, root, id, previous string) (RouteRecoveryRound, error) {
	empty := RouteRecoveryRound{}
	if !sandboxNodeID(id) || previous == id || previous != "" && !sandboxNodeID(previous) {
		return empty, ErrNodeRecovery
	}
	checkpoint, err := m.RequireIntentCheckpoint(ctx, root)
	if err != nil {
		return empty, err
	}
	sources, err := m.routeRecoverySources(ctx, intent, checkpoint)
	if err != nil {
		return empty, err
	}
	round := RouteRecoveryRound{Version: routeRecoveryRoundVersion, RecoveryID: id, PreviousID: previous,
		CheckpointDigest: checkpoint.StateDigest, Challenges: make([]domain.RouteRecoveryChallenge, 0, len(sources))}
	base := m.routeRecoveryKey(id)
	writes := make([]clientv3.Op, 0, len(sources)+2)
	for _, source := range sources {
		var nonce [32]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return empty, ErrNodeRecovery
		}
		signer, found := m.head.routedSigner(source.Receipt.Permit.Target.Scope)
		_, digest, err := domain.NodeRecoveryPublicKey(signer.PublicKey)
		if !found || err != nil {
			return empty, ErrNodeRecovery
		}
		challenge := domain.RouteRecoveryChallenge{Version: domain.RouteRecoveryChallengeVersion,
			AuthorityID: m.head.AuthorityID, Epoch: m.head.Epoch, Generation: m.head.Generation, RecoveryID: id,
			IntentRoot: root, IntentClusterID: checkpoint.IntentID, HeadDigest: checkpoint.HeadDigest,
			CheckpointDigest: checkpoint.StateDigest, Nonce: hex.EncodeToString(nonce[:]), SignerDigest: digest, Activation: source}
		if challenge.Validate(signer) != nil {
			return empty, domain.ErrNodeRecoveryProof
		}
		raw, err := json.Marshal(challenge)
		if err != nil || len(raw) > routeStageRecordLimit {
			return empty, domain.ErrNodeRecoveryProof
		}
		round.Challenges = append(round.Challenges, challenge)
		writes = append(writes, clientv3.OpPut(nodeChallengeKey(base, signer.Scope), string(raw)))
	}
	raw, err := json.Marshal(round)
	if err != nil || len(raw) > routeRecoveryRoundLimit {
		return empty, ErrNodeRecovery
	}
	conditions, err := m.sealedCheckpointCAS(checkpoint)
	if err != nil {
		return empty, err
	}
	current := m.routeRecoveryPrefix() + "current"
	conditions = append(conditions, clientv3.Compare(clientv3.Version(m.successorKey()), "=", 0),
		clientv3.Compare(clientv3.Version(base+"/"), "=", 0).WithPrefix())
	if previous == "" {
		conditions = append(conditions, clientv3.Compare(clientv3.Version(current), "=", 0))
	} else {
		conditions = append(conditions, clientv3.Compare(clientv3.Value(current), "=", previous), clientv3.Compare(clientv3.LeaseValue(current), "=", 0))
	}
	writes = append(writes, clientv3.OpPut(base+"/manifest", string(raw)), clientv3.OpPut(current, id))
	reply, err := m.authority.client.Txn(ctx).If(conditions...).Then(writes...).Commit()
	if err != nil || reply == nil || reply.Header == nil || reply.Header.ClusterId != m.authority.clusterID {
		return empty, ErrNodeRecovery
	}
	if reply.Succeeded {
		return round, nil
	}
	existing, _, err := m.readRouteRecoveryRound(ctx, checkpoint, id)
	if err != nil || existing.PreviousID != previous || len(existing.Challenges) != len(round.Challenges) {
		return empty, ErrNodeRecovery
	}
	for i, challenge := range existing.Challenges {
		candidate := round.Challenges[i]
		candidate.Nonce = challenge.Nonce
		if !candidate.Equal(challenge) {
			return empty, ErrNodeRecovery
		}
	}
	return existing, nil
}

func (m *WriterMaintenance) readRouteRecoveryRound(ctx context.Context, checkpoint WriterCheckpoint, id string) (RouteRecoveryRound, *mvccpb.KeyValue, error) {
	var round RouteRecoveryRound
	conditions, err := m.routeRoundConditions(checkpoint, id)
	if err != nil {
		return round, nil, err
	}
	rows, err := m.readRecoveryEntries(ctx, conditions, clientv3.OpGet(m.routeRecoveryKey(id)+"/manifest"), clientv3.OpGet(m.routeRecoveryPrefix()+"current"))
	if err != nil || !durableAuthRecord(rows[0], routeRecoveryRoundLimit) || !immutableKV(rows[0]) ||
		!durableAuthRecord(rows[1], 1024) || rows[0].CreateRevision != rows[1].ModRevision || rows[0].CreateRevision <= m.revision ||
		decode(rows[0].Value, &round) != nil || round.Version != routeRecoveryRoundVersion || round.RecoveryID != id ||
		round.CheckpointDigest != checkpoint.StateDigest || round.PreviousID == id || round.PreviousID != "" && !sandboxNodeID(round.PreviousID) ||
		len(round.Challenges) == 0 || len(round.Challenges) != len(m.head.RoutedSigners) {
		return RouteRecoveryRound{}, nil, ErrNodeRecovery
	}
	for i, challenge := range round.Challenges {
		signer := m.head.RoutedSigners[i]
		if !m.validRouteRecoveryChallenge(checkpoint, id, challenge, signer) {
			return RouteRecoveryRound{}, nil, ErrNodeRecovery
		}
	}
	return round, rows[0], nil
}

func (m *WriterMaintenance) validRouteRecoveryChallenge(checkpoint WriterCheckpoint, id string, c domain.RouteRecoveryChallenge, signer domain.NodeRecoverySigner) bool {
	return c.Validate(signer) == nil && c.RecoveryID == id && c.CheckpointDigest == checkpoint.StateDigest &&
		c.AuthorityID == m.head.AuthorityID && c.Epoch == m.head.Epoch && c.Generation == m.head.Generation &&
		c.HeadDigest == m.digest && c.IntentRoot == checkpoint.IntentRoot && c.IntentClusterID == checkpoint.IntentID
}

// ReadRouteRecoveryChallenge requires only the maintenance checkpoint,
// current round pointer and one immutable challenge in the node's scope.
func (m *WriterMaintenance) ReadRouteRecoveryChallenge(ctx context.Context, root, id string, scope domain.NodeRecoveryScope) (domain.RouteRecoveryChallenge, error) {
	var empty domain.RouteRecoveryChallenge
	checkpoint, err := m.RequireIntentCheckpoint(ctx, root)
	if err != nil {
		return empty, err
	}
	conditions, err := m.routeRoundConditions(checkpoint, id)
	if err != nil {
		return empty, err
	}
	rows, err := m.readRecoveryEntries(ctx, conditions, clientv3.OpGet(nodeChallengeKey(m.routeRecoveryKey(id), scope)),
		clientv3.OpGet(m.routeRecoveryPrefix()+"current"))
	var challenge domain.RouteRecoveryChallenge
	signer, found := m.head.routedSigner(scope)
	if err != nil || !found || !durableAuthRecord(rows[0], routeStageRecordLimit) || !immutableKV(rows[0]) ||
		!durableAuthRecord(rows[1], 1024) || rows[0].CreateRevision != rows[1].ModRevision || rows[0].CreateRevision <= m.revision ||
		decode(rows[0].Value, &challenge) != nil || !m.validRouteRecoveryChallenge(checkpoint, id, challenge, signer) {
		return empty, domain.ErrNodeRecoveryProof
	}
	return challenge, nil
}

func (m *WriterMaintenance) RecordRouteRecovery(ctx context.Context, root, id string, proof domain.SignedRouteRecovery) error {
	checkpoint, err := m.RequireIntentCheckpoint(ctx, root)
	if err != nil {
		return err
	}
	round, manifest, err := m.readRouteRecoveryRound(ctx, checkpoint, id)
	if err != nil {
		return err
	}
	scope := proof.Measurement.Challenge.Activation.Receipt.Permit.Target.Scope
	signer, found := m.head.routedSigner(scope)
	for _, challenge := range round.Challenges {
		if challenge.Activation.Receipt.Permit.Target.Scope != scope {
			continue
		}
		if !found || proof.Verify(challenge, signer) != nil {
			return domain.ErrNodeRecoveryProof
		}
		raw, err := json.Marshal(proof)
		if err != nil || len(raw) > routeStageRecordLimit {
			return domain.ErrNodeRecoveryProof
		}
		conditions, err := m.routeRoundConditions(checkpoint, id)
		if err != nil {
			return err
		}
		base := m.routeRecoveryKey(id)
		conditions = append(conditions, recordCondition(base+"/manifest", manifest),
			clientv3.Compare(clientv3.ModRevision(m.routeRecoveryPrefix()+"current"), "=", manifest.CreateRevision))
		return m.putRecoveryEvidence(ctx, conditions, nodeReceiptKey(base, scope), string(raw), routeStageRecordLimit)
	}
	return domain.ErrNodeRecoveryProof
}

func (m *WriterMaintenance) ConfirmRouteRecovery(ctx context.Context, root, id string) (RouteRecoveryResult, error) {
	result, _, err := m.confirmRouteRecovery(ctx, root, id)
	return result, err
}

func (m *WriterMaintenance) confirmRouteRecovery(ctx context.Context, root, id string) (RouteRecoveryResult, []clientv3.Cmp, error) {
	var empty RouteRecoveryResult
	checkpoint, err := m.RequireIntentCheckpoint(ctx, root)
	if err != nil {
		return empty, nil, err
	}
	round, manifest, err := m.readRouteRecoveryRound(ctx, checkpoint, id)
	if err != nil {
		return empty, nil, err
	}
	conditions, err := m.routeRoundConditions(checkpoint, id)
	if err != nil {
		return empty, nil, err
	}
	base := m.routeRecoveryKey(id)
	conditions = append(conditions, recordCondition(base+"/manifest", manifest),
		clientv3.Compare(clientv3.ModRevision(m.routeRecoveryPrefix()+"current"), "=", manifest.CreateRevision))
	reads := make([]clientv3.Op, 0, len(round.Challenges))
	for _, c := range round.Challenges {
		reads = append(reads, clientv3.OpGet(nodeReceiptKey(base, c.Activation.Receipt.Permit.Target.Scope)))
	}
	rows, err := m.readRecoveryEntries(ctx, conditions, reads...)
	if err != nil {
		return empty, nil, err
	}
	hash := sha256.New()
	hashField(hash, []byte(routeRecoveryResultVersion))
	hashField(hash, manifest.Value)
	for i, row := range rows {
		var proof domain.SignedRouteRecovery
		if row == nil {
			return empty, nil, ErrNodeRecoveryMissing
		}
		if !durableAuthRecord(row, routeStageRecordLimit) || !immutableKV(row) || row.CreateRevision <= manifest.CreateRevision ||
			decode(row.Value, &proof) != nil || proof.Verify(round.Challenges[i], m.head.RoutedSigners[i]) != nil {
			return empty, nil, domain.ErrNodeRecoveryProof
		}
		conditions = append(conditions, recordCondition(string(row.Key), row))
		hashField(hash, row.Value)
	}
	result := RouteRecoveryResult{Version: routeRecoveryResultVersion, AuthorityID: m.head.AuthorityID, Epoch: m.head.Epoch,
		RecoveryID: id, CheckpointDigest: checkpoint.StateDigest, ConfirmedScopes: len(rows), EvidenceDigest: hex.EncodeToString(hash.Sum(nil))}
	raw, err := json.Marshal(result)
	if err != nil {
		return empty, nil, err
	}
	if err := m.putRecoveryEvidence(ctx, conditions, base+"/verified", string(raw), 4<<10); err != nil {
		return empty, nil, err
	}
	conditions = append(conditions, clientv3.Compare(clientv3.Version(base+"/verified"), "=", 1),
		clientv3.Compare(clientv3.Value(base+"/verified"), "=", string(raw)), clientv3.Compare(clientv3.LeaseValue(base+"/verified"), "=", 0))
	return result, conditions, nil
}
