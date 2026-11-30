package etcd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
)

const combinedNodeRecoveryVersion = "switchyard.node-recovery-result.v2"

func (m *WriterMaintenance) recoverySourcesKey(id string) string {
	if len(m.head.RoutedSigners) == 0 {
		return m.roundKey(id) + "/verified"
	}
	return m.authority.key + "/recovery-evidence/" + component(m.head.Epoch) + "/" + component(id) + "/verified"
}

// Cohorts are selected by the issued head, never by whichever proof happens
// to be available. Every declared cohort must confirm the same checkpoint
// and recovery ID; a missing or invalid route proof cannot fall back to block.
func (m *WriterMaintenance) confirmRecoverySources(ctx context.Context, root, id string) (NodeRecoveryResult, []clientv3.Cmp, error) {
	var empty NodeRecoveryResult
	checkpoint, err := m.RequireIntentCheckpoint(ctx, root)
	if err != nil {
		return empty, nil, err
	}
	if len(m.head.RoutedSigners) == 0 {
		return m.confirmNodeRecovery(ctx, root, id)
	}
	var block NodeRecoveryResult
	var conditions []clientv3.Cmp
	if len(m.head.RecoverySigners) != 0 {
		block, conditions, err = m.confirmNodeRecovery(ctx, root, id)
		if err != nil {
			return empty, nil, err
		}
	}
	routes, routeConditions, err := m.confirmRouteRecovery(ctx, root, id)
	if err != nil {
		return empty, nil, err
	}
	if routes.AuthorityID != m.head.AuthorityID || routes.Epoch != m.head.Epoch || routes.RecoveryID != id ||
		routes.CheckpointDigest != checkpoint.StateDigest || block.Version != "" &&
		(block.AuthorityID != routes.AuthorityID || block.Epoch != routes.Epoch || block.RecoveryID != id || block.CheckpointDigest != routes.CheckpointDigest) {
		return empty, nil, ErrNodeRecovery
	}
	conditions = append(conditions, routeConditions...)
	hash := sha256.New()
	hashField(hash, []byte(combinedNodeRecoveryVersion))
	for _, source := range []any{block, routes} {
		raw, err := json.Marshal(source)
		if err != nil {
			return empty, nil, err
		}
		hashField(hash, raw)
	}
	scopes := make(map[domain.NodeRecoveryScope]struct{})
	for _, cohort := range [][]domain.NodeRecoverySigner{m.head.RecoverySigners, m.head.RoutedSigners} {
		for _, signer := range cohort {
			scopes[signer.Scope] = struct{}{}
		}
	}
	result := NodeRecoveryResult{Version: combinedNodeRecoveryVersion, AuthorityID: routes.AuthorityID, Epoch: routes.Epoch,
		RecoveryID: id, CheckpointDigest: routes.CheckpointDigest, ConfirmedScopes: len(scopes),
		EvidenceDigest: hex.EncodeToString(hash.Sum(nil))}
	raw, err := json.Marshal(result)
	if err != nil {
		return empty, nil, err
	}
	if err := m.putRecoveryEvidence(ctx, conditions, m.recoverySourcesKey(id), string(raw), 4<<10); err != nil {
		return empty, nil, err
	}
	key := m.recoverySourcesKey(id)
	conditions = append(conditions, clientv3.Compare(clientv3.Version(key), "=", 1),
		clientv3.Compare(clientv3.Value(key), "=", string(raw)), clientv3.Compare(clientv3.LeaseValue(key), "=", 0))
	return result, conditions, nil
}
