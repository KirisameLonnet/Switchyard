package etcd

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"path"
	"strings"

	clientv3 "go.etcd.io/etcd/client/v3"
)

func InitialIntentPeerVerifier(head WriterHead) func(tls.ConnectionState) error {
	return (&WriterFence{head: head}).VerifyPeer
}

// BootstrapWriterHead issues the first recovery epoch. A durable reservation
// precedes all writes to the intent authority. The active head and immutable
// issuance are published together only after the empty intent scope is bound.
func BootstrapWriterHead(ctx context.Context, authority, intent *clientv3.Client, headKey, root string, authorityClusterID uint64, head WriterHead) error {
	if ctx == nil || authority == nil || intent == nil || !validAuthorityPath(headKey) || !validAuthorityPath(root) ||
		!validWriterHead(head, authorityClusterID) || head.Generation != 1 || head.State != "active" ||
		(head.IntentRoot != "" && head.IntentRoot != root) {
		return ErrWriterClosed
	}
	legacyConfig := head.IntentRoot == ""
	head.IntentRoot = root
	raw, err := json.Marshal(head)
	if err != nil || len(raw) > 16<<10 {
		return ErrWriterClosed
	}
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	prepareKey, epochKey := headKey+"/bootstrap", writerEpochKey(headKey, head.Epoch)
	observed, err := authority.Txn(ctx).Then(clientv3.OpGet(headKey), clientv3.OpGet(prepareKey), clientv3.OpGet(epochKey)).Commit()
	if err != nil || observed == nil || observed.Header == nil || observed.Header.ClusterId != authorityClusterID {
		return ErrWriterClosed
	}
	records, err := transactionReads(observed.Responses, 3)
	if err != nil {
		return ErrWriterClosed
	}
	active, prepared, issued := records[0], records[1], records[2]
	if active != nil {
		// Replaying a completed bootstrap never changes the active head.
		if legacyConfig && string(active.Value) != string(raw) {
			legacy := head
			legacy.IntentRoot = ""
			legacyRaw, err := json.Marshal(legacy)
			if err != nil || string(active.Value) != string(legacyRaw) {
				return ErrWriterClosed
			}
			raw = legacyRaw
			legacySum := sha256.Sum256(raw)
			digest = hex.EncodeToString(legacySum[:])
		}
		if !immutableKV(prepared) || prepared.Lease != 0 || string(prepared.Value) != string(raw) ||
			!durableAuthRecord(active, 16<<10) || string(active.Value) != string(raw) ||
			!immutableKV(issued) || issued.Lease != 0 || issued.ModRevision != active.ModRevision || string(issued.Value) != digest {
			return ErrWriterClosed
		}
		return checkBootstrapMirror(ctx, intent, root, head.IntentClusterID, digest)
	}
	if issued != nil {
		return ErrWriterClosed
	}
	var preparedRevision int64
	if prepared != nil {
		if !immutableKV(prepared) || prepared.Lease != 0 || string(prepared.Value) != string(raw) {
			return ErrWriterClosed
		}
		preparedRevision = prepared.ModRevision
	} else {
		response, err := authority.Txn(ctx).If(clientv3.Compare(clientv3.Version(headKey), "=", 0),
			clientv3.Compare(clientv3.Version(prepareKey), "=", 0), clientv3.Compare(clientv3.Version(epochKey), "=", 0)).
			Then(clientv3.OpPut(prepareKey, string(raw))).Commit()
		if err != nil || response == nil || response.Header == nil || response.Header.ClusterId != authorityClusterID || !response.Succeeded {
			return ErrWriterClosed
		}
		preparedRevision = response.Header.Revision
	}
	if err := installBootstrapMirror(ctx, intent, root, head.IntentClusterID, digest); err != nil {
		return err
	}
	done, err := authority.Txn(ctx).If(clientv3.Compare(clientv3.Version(headKey), "=", 0),
		clientv3.Compare(clientv3.Version(epochKey), "=", 0), clientv3.Compare(clientv3.ModRevision(prepareKey), "=", preparedRevision),
		clientv3.Compare(clientv3.Value(prepareKey), "=", string(raw))).
		Then(clientv3.OpPut(headKey, string(raw)), clientv3.OpPut(epochKey, digest)).Commit()
	if err != nil || done == nil || done.Header == nil || done.Header.ClusterId != authorityClusterID || !done.Succeeded {
		return ErrWriterClosed
	}
	return nil
}

func validAuthorityPath(value string) bool {
	return len(value) > 1 && len(value) <= 512 && strings.HasPrefix(value, "/") && path.Clean(value) == value
}

func checkBootstrapMirror(ctx context.Context, intent *clientv3.Client, root string, clusterID uint64, digest string) error {
	result, err := intent.Get(ctx, writerHeadKey(root))
	if err != nil || result == nil || result.Header == nil || result.Header.ClusterId != clusterID ||
		len(result.Kvs) != 1 || result.Kvs[0] == nil || result.Kvs[0].Lease != 0 || string(result.Kvs[0].Value) != digest {
		return ErrWriterClosed
	}
	return nil
}

func installBootstrapMirror(ctx context.Context, intent *clientv3.Client, root string, clusterID uint64, digest string) error {
	const maxObservedKeys = 2
	result, err := intent.Get(ctx, root+"/", clientv3.WithPrefix(), clientv3.WithLimit(maxObservedKeys))
	if err != nil || result == nil || result.Header == nil || result.Header.ClusterId != clusterID || result.More {
		return ErrWriterClosed
	}
	key := writerHeadKey(root)
	if len(result.Kvs) != 0 {
		if len(result.Kvs) == 1 && result.Kvs[0] != nil && string(result.Kvs[0].Key) == key &&
			immutableKV(result.Kvs[0]) && result.Kvs[0].Lease == 0 && string(result.Kvs[0].Value) == digest {
			return nil
		}
		return ErrWriterClosed
	}
	written, err := intent.Txn(ctx).If(clientv3.Compare(clientv3.Version(root+"/"), "=", 0).WithPrefix()).
		Then(clientv3.OpPut(key, digest)).Commit()
	if err != nil || written == nil || written.Header == nil || written.Header.ClusterId != clusterID || !written.Succeeded {
		return ErrWriterClosed
	}
	return nil
}
