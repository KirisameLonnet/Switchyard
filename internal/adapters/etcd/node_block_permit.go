package etcd

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
)

var ErrBlockPermit = errors.New("node block permit is missing, expired or unavailable")
var ErrBlockPermitConflict = errors.New("node namespace already has a different initial block permit")

const maxBlockPermitLife = 3 * time.Minute

// NodeBlockAuthority verifies the independently issued active head without
// requiring the node to possess or impersonate a controller write credential.
// The intent client must have read access only to the writer mirror and the
// node's exact assignment key. Per-key ACLs are configured in etcd.
type NodeBlockAuthority struct{ fence *WriterFence }

func OpenNodeBlockAuthority(ctx context.Context, client *clientv3.Client, key string, clusterID uint64, authorityID, epoch string) (*NodeBlockAuthority, error) {
	if ctx == nil || client == nil || key == "" || clusterID == 0 || authorityID == "" || epoch == "" {
		return nil, ErrWriterClosed
	}
	fence := &WriterFence{client: client, key: key, epoch: epoch, clusterID: clusterID}
	head, revision, digest, err := fence.readHead(ctx)
	if err != nil || head.AuthorityID != authorityID || head.State != "active" {
		return nil, ErrWriterClosed
	}
	fence.head, fence.revision, fence.digest = head, revision, digest
	return &NodeBlockAuthority{fence: fence}, nil
}

func (a *NodeBlockAuthority) VerifyPeer(state tls.ConnectionState) error {
	return a.fence.VerifyPeer(state)
}

func blockPermitKey(root, tenant, node, namespace string) string {
	return root + "/tenants/" + component(tenant) + "/nodes/" + component(node) +
		"/namespaces/" + component(namespace) + "/initial-block"
}

func validBlockPermit(permit domain.InitialBlockPermit, epoch string, now time.Time) bool {
	expiry, err := time.Parse(time.RFC3339, permit.ExpiresAt)
	return sandboxNodeID(permit.TenantID) && sandboxNodeID(permit.NodeID) && sandboxNodeID(permit.NamespaceID) &&
		sandboxNodeID(permit.LeaseID) && sandboxNodeID(permit.OperationID) && permit.Epoch == epoch &&
		validDigest(permit.PlanHash) && err == nil && expiry.UTC().Format(time.RFC3339) == permit.ExpiresAt &&
		expiry.After(now) && expiry.Sub(now) <= maxBlockPermitLife
}

// Read verifies the current independent epoch and reads one immutable
// assignment from its matching intent mirror. The caller must recheck
// immediately before sending any native mutation.
func (a *NodeBlockAuthority) Read(ctx context.Context, intent *clientv3.Client, root, tenant, node, namespace, operationID string) (domain.InitialBlockPermit, error) {
	empty := domain.InitialBlockPermit{}
	if a == nil || a.fence == nil || ctx == nil || intent == nil || root == "" ||
		!sandboxNodeID(tenant) || !sandboxNodeID(node) || !sandboxNodeID(namespace) || !sandboxNodeID(operationID) {
		return empty, ErrBlockPermit
	}
	store := Store{client: intent, root: root, writer: a.fence}
	key := blockPermitKey(root, tenant, node, namespace)
	operation := blockOperationKey(root, tenant, operationID)
	resp, err := store.txn(ctx).Then(clientv3.OpGet(key), clientv3.OpGet(operation)).Commit()
	if err != nil {
		return empty, errors.Join(ErrBlockPermit, err)
	}
	if resp == nil || !resp.Succeeded {
		return empty, ErrBlockPermit
	}
	records, err := transactionReads(resp.Responses, 2)
	if err != nil || !durableAuthRecord(records[0], 8<<10) || !immutableKV(records[0]) ||
		!immutableKV(records[1]) || records[0].CreateRevision != records[1].CreateRevision || string(records[1].Value) != key {
		return empty, ErrBlockPermit
	}
	var permit domain.InitialBlockPermit
	if decode(records[0].Value, &permit) != nil || permit.TenantID != tenant || permit.NodeID != node ||
		permit.NamespaceID != namespace || permit.OperationID != operationID || !validBlockPermit(permit, a.fence.epoch, time.Now()) {
		return empty, ErrBlockPermit
	}
	return permit, nil
}

// IssueInitialBlockPermit records exactly one immutable first assignment per
// node namespace. Its operation ID is also reserved in the tenant globally.
// The caller is the trusted operator entry point using an active writer.
func (s *Store) IssueInitialBlockPermit(ctx context.Context, permit domain.InitialBlockPermit) error {
	if s == nil || s.writer == nil || ctx == nil || !validBlockPermit(permit, s.writer.epoch, time.Now()) {
		return ErrBlockPermit
	}
	data, err := json.Marshal(permit)
	if err != nil || len(data) > 8<<10 {
		return ErrBlockPermit
	}
	key := blockPermitKey(s.root, permit.TenantID, permit.NodeID, permit.NamespaceID)
	operation := blockOperationKey(s.root, permit.TenantID, permit.OperationID)
	resp, err := s.txn(ctx).If(
		clientv3.Compare(clientv3.Version(key), "=", 0),
		clientv3.Compare(clientv3.Version(operation), "=", 0),
	).Then(clientv3.OpPut(key, string(data)), clientv3.OpPut(operation, key)).
		Else(clientv3.OpGet(key), clientv3.OpGet(operation)).Commit()
	if err != nil || resp == nil {
		return ErrBlockPermit
	}
	if resp.Succeeded {
		return nil
	}
	records, err := transactionReads(resp.Responses, 2)
	if err == nil && immutableKV(records[0]) && immutableKV(records[1]) && records[0].CreateRevision == records[1].CreateRevision &&
		string(records[0].Value) == string(data) && string(records[1].Value) == key {
		return nil
	}
	return ErrBlockPermitConflict
}

func blockOperationKey(root, tenant, id string) string {
	return root + "/tenants/" + component(tenant) + "/block-operations/" + component(id)
}
