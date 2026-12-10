package etcd

import (
	"context"
	"crypto/tls"
	"encoding/json"

	clientv3 "go.etcd.io/etcd/client/v3"
)

// WriterMaintenance authorizes the closure of one issued writer epoch. It
// holds no credentials for opening a later epoch.
type WriterMaintenance struct {
	authority      *WriterFence
	head           WriterHead
	digest         string
	revision       int64
	releaseObjects releaseObjectReader
}

// LoadWriterMaintenance uses the operator's independent-authority client.
// Repeating the command after an unknown result can resume the local seal.
func LoadWriterMaintenance(ctx context.Context, authority *clientv3.Client, key string, clusterID uint64, authorityID, epoch string, timeouts Timeouts) (*WriterMaintenance, error) {
	if authority == nil || key == "" || clusterID == 0 || authorityID == "" || epoch == "" {
		return nil, ErrWriterClosed
	}
	fence := &WriterFence{client: authority, key: key, epoch: epoch, clusterID: clusterID, timeouts: timeouts}
	head, revision, digest, err := fence.readHead(ctx)
	if err != nil || head.AuthorityID != authorityID {
		return nil, ErrWriterClosed
	}
	fence.head = head
	return &WriterMaintenance{authority: fence, head: head, revision: revision, digest: digest}, nil
}

// VerifyPeer pins the operator's connection to the issued intent endpoints.
func (m *WriterMaintenance) VerifyPeer(state tls.ConnectionState) error {
	return m.authority.VerifyPeer(state)
}

// Enter first persists maintenance at the independent authority, closing the
// application gate across replicas. It then seals the old business cluster in
// a transaction, excluding even a pending writer that read the old head.
// An unreachable business cluster leaves independent maintenance in force.
func (m *WriterMaintenance) Enter(ctx context.Context, intent *clientv3.Client, root string) error {
	if ctx == nil || m == nil || m.authority == nil || intent == nil || !validAuthorityPath(root) ||
		(m.head.IntentRoot != "" && m.head.IntentRoot != root) {
		return ErrWriterClosed
	}
	if m.head.State == "active" {
		closed := m.head
		closed.State = "maintenance"
		data, err := json.Marshal(closed)
		if err != nil {
			return ErrWriterClosed
		}
		f := m.authority
		response, err := f.client.Txn(ctx).If(clientv3.Compare(clientv3.ModRevision(f.key), "=", m.revision)).
			Then(clientv3.OpPut(f.key, string(data))).Commit()
		if err != nil || response == nil || response.Header == nil || response.Header.ClusterId != f.clusterID || !response.Succeeded {
			return ErrWriterClosed
		}
	}
	// Observe the expected cluster before sending the CAS. The CLI also pins
	// every mTLS connection to that epoch's public key.
	key := writerHeadKey(root)
	current, err := intent.Get(ctx, key)
	if err != nil || current == nil || current.Header == nil || current.Header.ClusterId != m.head.IntentClusterID ||
		len(current.Kvs) != 1 || !durableAuthRecord(current.Kvs[0], 512) {
		return ErrWriterClosed
	}
	sealed := "maintenance:" + m.digest
	if string(current.Kvs[0].Value) == sealed {
		return nil
	}
	if string(current.Kvs[0].Value) != m.digest {
		return ErrWriterClosed
	}
	response, err := intent.Txn(ctx).If(
		clientv3.Compare(clientv3.ModRevision(key), "=", current.Kvs[0].ModRevision),
		clientv3.Compare(clientv3.Value(key), "=", string(current.Kvs[0].Value)),
	).Then(clientv3.OpPut(key, sealed)).Commit()
	if err != nil || response == nil || response.Header == nil || response.Header.ClusterId != m.head.IntentClusterID || !response.Succeeded {
		return ErrWriterClosed
	}
	return nil
}
