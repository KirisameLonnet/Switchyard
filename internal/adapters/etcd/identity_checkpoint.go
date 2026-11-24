package etcd

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
)

const identityCheckpointSchema = "switchyard.identity-checkpoint.v1"

var ErrIdentityCheckpoint = errors.New("paired identity checkpoint is unavailable")
var ErrIdentityCheckpointMismatch = errors.New("restored identity pair does not match the sealed checkpoint")

type IdentityCheckpoint struct {
	Schema       string                  `json:"schemaVersion"`
	AuthorityID  string                  `json:"authorityId"`
	Epoch        string                  `json:"authorityEpoch"`
	IntentRoot   string                  `json:"intentRoot"`
	IntentDigest string                  `json:"intentStateSha256"`
	Identity     domain.IdentitySnapshot `json:"identity"`
}

func validIdentityDatabase(database domain.IdentityDatabase) bool {
	number, err := strconv.ParseInt(database.ClusterID, 10, 64)
	return err == nil && number != 0 && strconv.FormatInt(number, 10) == database.ClusterID &&
		sandboxNodeID(database.Database) && sandboxNodeID(database.Schema)
}

func validIdentityOrigin(origin domain.IdentityOrigin) bool {
	return sandboxNodeID(origin.PrincipalBinding) && validIdentityDatabase(origin.Product) && validIdentityDatabase(origin.Kratos) &&
		origin.Product.Schema == "switchyard_identity" && origin.Kratos.Schema != origin.Product.Schema
}

func validIdentityDataset(dataset domain.IdentityDataset) bool {
	return dataset.MajorVersion >= 14 &&
		dataset.Tables > 0 && dataset.Sequences >= 0 && dataset.Rows > 0 && validDigest(dataset.Digest)
}

func validIdentitySnapshot(snapshot domain.IdentitySnapshot) bool {
	return validIdentityOrigin(snapshot.Origin()) && validIdentityDataset(snapshot.Product) && validIdentityDataset(snapshot.Kratos)
}

func (m *WriterMaintenance) identityCheckpointKey() string {
	return m.authority.key + "/identity-checkpoints/" + component(m.head.Epoch)
}

func (m *WriterMaintenance) identityCheckpointCAS(intent WriterCheckpoint) ([]clientv3.Cmp, error) {
	raw, err := json.Marshal(intent)
	if err != nil {
		return nil, ErrIdentityCheckpoint
	}
	key := writerCheckpointKey(m.authority.key, m.head.Epoch)
	return []clientv3.Cmp{
		clientv3.Compare(clientv3.ModRevision(m.authority.key), "=", m.revision),
		clientv3.Compare(clientv3.Version(key), "=", 1),
		clientv3.Compare(clientv3.Value(key), "=", string(raw)),
	}, nil
}

func (m *WriterMaintenance) RequireIntentCheckpoint(ctx context.Context, root string) (WriterCheckpoint, error) {
	if !m.checkpointReady(ctx, root) {
		return WriterCheckpoint{}, ErrIdentityCheckpoint
	}
	intent, exists, err := m.loadCheckpoint(ctx)
	if err != nil || !exists || intent.IntentRoot != root {
		return WriterCheckpoint{}, ErrIdentityCheckpoint
	}
	return intent, nil
}

// CaptureIdentityCheckpoint records a paired logical snapshot in the
// independent authority. A new attempt may only recover the exact same pair.
func (m *WriterMaintenance) CaptureIdentityCheckpoint(ctx context.Context, root string, identity domain.IdentitySnapshot) (IdentityCheckpoint, error) {
	empty := IdentityCheckpoint{}
	if !validIdentitySnapshot(identity) {
		return empty, ErrIdentityCheckpoint
	}
	intent, err := m.RequireIntentCheckpoint(ctx, root)
	if err != nil {
		return empty, err
	}
	if m.head.IdentityOrigin == nil || identity.Origin() != *m.head.IdentityOrigin {
		return empty, ErrIdentityCheckpointMismatch
	}
	record := IdentityCheckpoint{Schema: identityCheckpointSchema, AuthorityID: m.head.AuthorityID, Epoch: m.head.Epoch,
		IntentRoot: root, IntentDigest: intent.StateDigest, Identity: identity}
	value, err := json.Marshal(record)
	if err != nil || len(value) > 8<<10 {
		return empty, ErrIdentityCheckpoint
	}
	conditions, err := m.identityCheckpointCAS(intent)
	if err != nil {
		return empty, err
	}
	key := m.identityCheckpointKey()
	result, err := m.authority.client.Txn(ctx).If(append(conditions, clientv3.Compare(clientv3.Version(key), "=", 0))...).
		Then(clientv3.OpPut(key, string(value))).Commit()
	if err != nil || result == nil || result.Header == nil || result.Header.ClusterId != m.authority.clusterID {
		return empty, ErrIdentityCheckpoint
	}
	if result.Succeeded {
		return record, nil
	}
	previous, err := m.ReadIdentityCheckpoint(ctx, root)
	if err != nil {
		return empty, err
	}
	if previous != record {
		return empty, ErrIdentityCheckpointMismatch
	}
	return previous, nil
}

func (m *WriterMaintenance) ReadIdentityCheckpoint(ctx context.Context, root string) (IdentityCheckpoint, error) {
	empty := IdentityCheckpoint{}
	intent, err := m.RequireIntentCheckpoint(ctx, root)
	if err != nil {
		return empty, err
	}
	conditions, err := m.identityCheckpointCAS(intent)
	if err != nil {
		return empty, err
	}
	reply, err := m.authority.client.Txn(ctx).If(conditions...).Then(clientv3.OpGet(m.identityCheckpointKey())).Commit()
	if err != nil || reply == nil || reply.Header == nil || reply.Header.ClusterId != m.authority.clusterID || !reply.Succeeded {
		return empty, ErrIdentityCheckpoint
	}
	records, err := transactionReads(reply.Responses, 1)
	var record IdentityCheckpoint
	if err != nil || !durableAuthRecord(records[0], 8<<10) || !immutableKV(records[0]) || records[0].ModRevision <= m.revision ||
		decode(records[0].Value, &record) != nil || record.Schema != identityCheckpointSchema ||
		record.AuthorityID != m.head.AuthorityID || record.Epoch != m.head.Epoch || record.IntentRoot != root ||
		record.IntentDigest != intent.StateDigest || !validIdentitySnapshot(record.Identity) || m.head.IdentityOrigin == nil ||
		record.Identity.Origin() != *m.head.IdentityOrigin {
		return empty, ErrIdentityCheckpoint
	}
	return record, nil
}

func (m *WriterMaintenance) CompareIdentityCheckpoint(ctx context.Context, root string, restored domain.IdentitySnapshot) (IdentityCheckpoint, error) {
	checkpoint, err := m.ReadIdentityCheckpoint(ctx, root)
	if err != nil {
		return IdentityCheckpoint{}, err
	}
	original := checkpoint.Identity
	if !validIdentitySnapshot(restored) || restored.PrincipalBinding != original.PrincipalBinding ||
		restored.Product.ClusterID == original.Product.ClusterID || restored.Kratos.ClusterID == original.Kratos.ClusterID {
		return IdentityCheckpoint{}, ErrIdentityCheckpointMismatch
	}
	for _, pair := range [][2]domain.IdentityDataset{{original.Product, restored.Product}, {original.Kratos, restored.Kratos}} {
		previous, current := pair[0], pair[1]
		previous.ClusterID, previous.Database = current.ClusterID, current.Database
		if previous != current {
			return IdentityCheckpoint{}, ErrIdentityCheckpointMismatch
		}
	}
	return checkpoint, nil
}
