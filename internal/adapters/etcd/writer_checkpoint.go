package etcd

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash"
	"slices"
	"strings"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"
)

var ErrCheckpoint = errors.New("sealed intent checkpoint unavailable")
var ErrCheckpointMismatch = errors.New("restored intent does not match the sealed checkpoint")

const checkpointPageSize = 24
const checkpointMaxKeys = 100000
const checkpointMaxBytes = 256 << 20
const checkpointSchema = "switchyard.writer-checkpoint.v1"

// WriterCheckpoint describes the durable bytes in the maintenance-sealed
// namespace at one linear read revision. It is held in the independent
// recovery authority. It is an input to recovery reconciliation.
type WriterCheckpoint struct {
	Schema       string `json:"schemaVersion"`
	AuthorityID  string `json:"authorityId"`
	Epoch        string `json:"authorityEpoch"`
	HeadDigest   string `json:"issuedHeadSha256"`
	IntentRoot   string `json:"intentRoot"`
	IntentID     uint64 `json:"intentClusterId"`
	ReadRevision int64  `json:"readRevision"`
	Records      int    `json:"records"`
	StateDigest  string `json:"stateSha256"`
}

type checkpointScan struct {
	revision     int64
	records      int
	digest       string
	actualDigest string
	mirror       string
	mirrorRev    int64
}

// CaptureCheckpoint records a monotonic one-time checkpoint after the old
// business cluster's writer mirror has been sealed. Repetition is accepted
// only when the exact same durable content was re-observed.
func (m *WriterMaintenance) CaptureCheckpoint(ctx context.Context, intent *clientv3.Client, root string) (WriterCheckpoint, error) {
	empty := WriterCheckpoint{}
	if !m.checkpointReady(ctx, root) || intent == nil {
		return empty, ErrCheckpoint
	}
	f := m.authority
	scan, err := scanCheckpoint(ctx, intent, root, m.head.IntentClusterID)
	if err != nil || scan.mirror != "maintenance:"+m.digest {
		return empty, ErrCheckpoint
	}
	previous, previousKV, err := m.loadCheckpoint(ctx)
	if err != nil {
		return empty, err
	}
	proposed := WriterCheckpoint{Schema: checkpointSchema, AuthorityID: m.head.AuthorityID, Epoch: m.head.Epoch,
		HeadDigest: m.digest, IntentRoot: root, IntentID: m.head.IntentClusterID, ReadRevision: scan.revision,
		Records: scan.records, StateDigest: scan.digest}
	if previousKV {
		if previous.IntentRoot != root || previous.StateDigest != scan.digest || previous.Records != scan.records {
			return empty, ErrCheckpointMismatch
		}
		return previous, nil
	}
	raw, err := json.Marshal(proposed)
	if err != nil {
		return empty, ErrCheckpoint
	}
	key := writerCheckpointKey(f.key, m.head.Epoch)
	result, err := f.client.Txn(ctx).If(
		clientv3.Compare(clientv3.ModRevision(f.key), "=", m.revision),
		clientv3.Compare(clientv3.Version(key), "=", 0),
	).Then(clientv3.OpPut(key, string(raw))).Commit()
	if err != nil || result == nil || result.Header == nil || result.Header.ClusterId != f.clusterID {
		return empty, ErrCheckpoint
	}
	if result.Succeeded {
		return proposed, nil
	}
	previous, previousKV, err = m.loadCheckpoint(ctx)
	if err != nil || !previousKV || previous.IntentRoot != root || previous.StateDigest != scan.digest || previous.Records != scan.records {
		return empty, ErrCheckpoint
	}
	return previous, nil
}

// CompareRestoredCheckpoint checks the newly restored cluster without changing
// it or the independent authority. It preserves maintenance on both success
// and failure. Identity and node watermarks have independent proofs.
func (m *WriterMaintenance) CompareRestoredCheckpoint(ctx context.Context, restored *clientv3.Client, root string, restoredClusterID uint64) (WriterCheckpoint, error) {
	return m.compareRestoredCheckpoint(ctx, restored, root, restoredClusterID, nil)
}

func (m *WriterMaintenance) compareRestoredCheckpoint(ctx context.Context, restored *clientv3.Client, root string, restoredClusterID uint64, visit func(*mvccpb.KeyValue) error) (WriterCheckpoint, error) {
	empty := WriterCheckpoint{}
	if !m.checkpointReady(ctx, root) || restored == nil || restoredClusterID == 0 ||
		restoredClusterID == m.head.IntentClusterID || restoredClusterID == m.authority.clusterID {
		return empty, ErrCheckpoint
	}
	checkpoint, exists, err := m.loadCheckpoint(ctx)
	if err != nil || !exists || checkpoint.IntentRoot != root {
		return empty, ErrCheckpoint
	}
	scan, err := scanCheckpointEntries(ctx, restored, root, restoredClusterID, visit)
	if err != nil {
		return empty, err
	}
	if scan.mirror != "maintenance:"+m.digest || scan.records != checkpoint.Records || scan.digest != checkpoint.StateDigest {
		return empty, ErrCheckpointMismatch
	}
	recheck, exists, err := m.loadCheckpoint(ctx)
	if err != nil || !exists || recheck != checkpoint {
		return empty, ErrCheckpoint
	}
	return checkpoint, nil
}

func (m *WriterMaintenance) checkpointReady(ctx context.Context, root string) bool {
	return m != nil && m.authority != nil && m.head.State == "maintenance" && ctx != nil &&
		validAuthorityPath(root) && m.head.IntentRoot == root
}

// VerifyRestoredPeer adds a retired-key check to the operator's configured
// trust roots and expected restored cluster ID.
func (m *WriterMaintenance) VerifyRestoredPeer(state tls.ConnectionState) error {
	if m == nil || len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 {
		return ErrCheckpoint
	}
	key := sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo)
	if slices.Contains(m.head.IntentServerKeys, hex.EncodeToString(key[:])) {
		return ErrCheckpoint
	}
	return nil
}

func (m *WriterMaintenance) loadCheckpoint(ctx context.Context) (WriterCheckpoint, bool, error) {
	empty := WriterCheckpoint{}
	f := m.authority
	key := writerCheckpointKey(f.key, m.head.Epoch)
	reply, err := f.client.Txn(ctx).If(clientv3.Compare(clientv3.ModRevision(f.key), "=", m.revision)).
		Then(clientv3.OpGet(key)).Commit()
	if err != nil || reply == nil || reply.Header == nil || reply.Header.ClusterId != f.clusterID || !reply.Succeeded {
		return empty, false, ErrCheckpoint
	}
	results, err := transactionReads(reply.Responses, 1)
	if err != nil {
		return empty, false, ErrCheckpoint
	}
	kv := results[0]
	if kv == nil {
		return empty, false, nil
	}
	var record WriterCheckpoint
	if !immutableKV(kv) || !durableAuthRecord(kv, 8<<10) || kv.ModRevision <= m.revision || decode(kv.Value, &record) != nil ||
		record.Schema != checkpointSchema || record.AuthorityID != m.head.AuthorityID || record.Epoch != m.head.Epoch ||
		record.HeadDigest != m.digest || record.IntentID != m.head.IntentClusterID || record.ReadRevision < 1 ||
		record.Records < 1 || record.Records > checkpointMaxKeys || !validDigest(record.StateDigest) {
		return empty, false, ErrCheckpoint
	}
	return record, true, nil
}

func writerCheckpointKey(headKey, epoch string) string {
	return headKey + "/checkpoints/" + component(epoch)
}

func scanCheckpoint(ctx context.Context, client *clientv3.Client, root string, expectedCluster uint64) (checkpointScan, error) {
	return scanCheckpointEntries(ctx, client, root, expectedCluster, nil)
}

func scanCheckpointEntries(ctx context.Context, client *clientv3.Client, root string, expectedCluster uint64, visit func(*mvccpb.KeyValue) error) (checkpointScan, error) {
	return scanCheckpointProjected(ctx, client, root, expectedCluster, visit, nil)
}

func scanCheckpointProjected(ctx context.Context, client *clientv3.Client, root string, expectedCluster uint64,
	visit func(*mvccpb.KeyValue) error, projection func(*mvccpb.KeyValue) (original, staged []byte, err error)) (checkpointScan, error) {
	prefix := root + "/"
	end := clientv3.GetPrefixRangeEnd(prefix)
	start := prefix
	state := sha256.New()
	hashField(state, []byte(checkpointSchema))
	hashField(state, []byte(root))
	var actual hash.Hash
	if projection != nil {
		actual = sha256.New()
		hashField(actual, []byte(checkpointSchema))
		hashField(actual, []byte(root))
	}
	var scan checkpointScan
	bytesRead := 0
	for {
		options := []clientv3.OpOption{
			clientv3.WithRange(end), clientv3.WithLimit(checkpointPageSize), clientv3.WithSort(clientv3.SortByKey, clientv3.SortAscend),
		}
		if scan.revision != 0 {
			options = append(options, clientv3.WithRev(scan.revision))
		}
		page, err := client.Get(ctx, start, options...)
		if err != nil || page == nil || page.Header == nil || page.Header.ClusterId != expectedCluster ||
			page.Header.Revision <= 0 || len(page.Kvs) > checkpointPageSize || (len(page.Kvs) == 0 && page.More) {
			return checkpointScan{}, ErrCheckpoint
		}
		if scan.revision == 0 {
			scan.revision = page.Header.Revision
		}
		for _, kv := range page.Kvs {
			if kv == nil || kv.Lease != 0 || !strings.HasPrefix(string(kv.Key), prefix) ||
				string(kv.Key) < start || kv.CreateRevision < 1 || kv.ModRevision < kv.CreateRevision || kv.ModRevision > scan.revision {
				return checkpointScan{}, ErrCheckpoint
			}
			start = string(kv.Key) + "\x00"
			scan.records++
			bytesRead += len(kv.Key) + len(kv.Value)
			if scan.records > checkpointMaxKeys || bytesRead > checkpointMaxBytes {
				return checkpointScan{}, ErrCheckpoint
			}
			if visit != nil {
				if err := visit(kv); err != nil {
					return checkpointScan{}, err
				}
			}
			if string(kv.Key) == writerHeadKey(root) {
				scan.mirror = string(kv.Value)
				scan.mirrorRev = kv.ModRevision
			}
			value := kv.Value
			if projection != nil {
				var staged []byte
				var err error
				value, staged, err = projection(kv)
				if err != nil {
					return checkpointScan{}, err
				}
				hashField(actual, kv.Key)
				hashField(actual, staged)
			}
			hashField(state, kv.Key)
			hashField(state, value)
		}
		if !page.More {
			break
		}
	}
	// Require a stable revision across the scan and a final linearized read.
	current, err := client.Get(ctx, writerHeadKey(root))
	if err != nil || current == nil || current.Header == nil || current.Header.ClusterId != expectedCluster ||
		current.Header.Revision != scan.revision || len(current.Kvs) != 1 || current.Kvs[0] == nil ||
		current.Kvs[0].Lease != 0 || current.Kvs[0].ModRevision != scan.mirrorRev || string(current.Kvs[0].Value) != scan.mirror {
		return checkpointScan{}, ErrCheckpoint
	}
	scan.digest = hex.EncodeToString(state.Sum(nil))
	if actual != nil {
		scan.actualDigest = hex.EncodeToString(actual.Sum(nil))
	}
	return scan, nil
}
