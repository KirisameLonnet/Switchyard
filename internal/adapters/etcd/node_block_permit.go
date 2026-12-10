package etcd

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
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

func OpenNodeBlockAuthority(ctx context.Context, client *clientv3.Client, key string, clusterID uint64, authorityID, epoch string, timeouts Timeouts) (*NodeBlockAuthority, error) {
	if ctx == nil || client == nil || key == "" || clusterID == 0 || authorityID == "" || epoch == "" {
		return nil, ErrWriterClosed
	}
	fence := &WriterFence{client: client, key: key, epoch: epoch, clusterID: clusterID, timeouts: timeouts}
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

func (a *NodeBlockAuthority) ActiveReceiptAuthority(ctx context.Context) (string, uint64, error) {
	if a == nil || a.fence == nil || ctx == nil || a.fence.check(ctx) != nil {
		return "", 0, ErrWriterClosed
	}
	return a.fence.head.AuthorityID, a.fence.head.Generation, nil
}

func blockPermitKey(root, tenant, node, namespace string) string {
	return root + "/tenants/" + component(tenant) + "/nodes/" + component(node) +
		"/namespaces/" + component(namespace) + "/initial-block"
}

func openWrtSuccessorPermitKey(base string, revision uint64) string {
	return base + "-successor/" + strconv.FormatUint(revision, 10)
}

func blockAssignmentKey(root string, permit domain.InitialBlockPermit) string {
	key := blockPermitKey(root, permit.TenantID, permit.NodeID, permit.NamespaceID)
	if permit.Platform == domain.InitialBlockOpenWrtPolicy {
		return openWrtPolicyPermitKey(key, permit.TargetRevision, permit.OperationID)
	}
	if permit.PreviousRevision != 0 {
		return openWrtSuccessorPermitKey(key, permit.TargetRevision)
	}
	return key
}

func blockPermitExpiry(permit domain.InitialBlockPermit, epoch string) (time.Time, bool) {
	expiry, err := time.Parse(time.RFC3339, permit.ExpiresAt)
	return expiry, sandboxNodeID(permit.TenantID) && sandboxNodeID(permit.NodeID) && sandboxNodeID(permit.NamespaceID) &&
		sandboxNodeID(permit.LeaseID) && sandboxNodeID(permit.OperationID) && permit.Epoch == epoch &&
		validDigest(permit.PlanHash) && validPermitRelease(permit) && err == nil && expiry.UTC().Format(time.RFC3339) == permit.ExpiresAt
}

func validBlockPermit(permit domain.InitialBlockPermit, epoch string, now time.Time) bool {
	expiry, valid := blockPermitExpiry(permit, epoch)
	return valid && expiry.After(now) && expiry.Sub(now) <= maxBlockPermitLife
}

// Read verifies the independent epoch and immutable assignment. For a
// published operation it also reads the current target pointer and artifact
// under the same authority. Recheck immediately before native mutation.
func (a *NodeBlockAuthority) Read(ctx context.Context, intent *clientv3.Client, root, tenant, node, namespace, operationID string) (domain.InitialBlockAssignment, error) {
	return a.read(ctx, intent, root, tenant, node, namespace, operationID, 0)
}

// ReadOpenWrtSuccessor reads only the explicitly configured revision's keys.
func (a *NodeBlockAuthority) ReadOpenWrtSuccessor(ctx context.Context, intent *clientv3.Client, root, tenant, node, namespace, operationID string, revision uint64) (domain.InitialBlockAssignment, error) {
	if revision == 0 {
		return domain.InitialBlockAssignment{}, ErrBlockPermit
	}
	return a.read(ctx, intent, root, tenant, node, namespace, operationID, revision)
}

func openWrtPolicyPermitKey(base string, revision uint64, operation string) string {
	return base + "-policy/" + strconv.FormatUint(revision, 10) + "/" + component(operation)
}

func (a *NodeBlockAuthority) ReadOpenWrtPolicy(ctx context.Context, intent *clientv3.Client, root, tenant, node, namespace, operation string, revision uint64) (domain.InitialBlockAssignment, error) {
	if revision == 0 {
		return domain.InitialBlockAssignment{}, ErrBlockPermit
	}
	return a.readPermit(ctx, intent, root, tenant, node, namespace, operation, revision, true)
}

func (a *NodeBlockAuthority) read(ctx context.Context, intent *clientv3.Client, root, tenant, node, namespace, operationID string, successor uint64) (domain.InitialBlockAssignment, error) {
	return a.readPermit(ctx, intent, root, tenant, node, namespace, operationID, successor, false)
}
func (a *NodeBlockAuthority) readPermit(ctx context.Context, intent *clientv3.Client, root, tenant, node, namespace, operationID string, successor uint64, policy bool) (domain.InitialBlockAssignment, error) {
	empty := domain.InitialBlockAssignment{}
	if a == nil || a.fence == nil || ctx == nil || intent == nil || root == "" ||
		!sandboxNodeID(tenant) || !sandboxNodeID(node) || !sandboxNodeID(namespace) || !sandboxNodeID(operationID) {
		return empty, ErrBlockPermit
	}
	store := Store{client: intent, root: root, writer: a.fence}
	return store.readNodeBlockPermit(ctx, tenant, node, namespace, operationID, successor, policy)
}

func (store *Store) readNodeBlockPermit(ctx context.Context, tenant, node, namespace, operationID string, successor uint64, policy bool) (domain.InitialBlockAssignment, error) {
	var empty domain.InitialBlockAssignment
	root, epoch := store.root, store.writer.epoch
	key := blockPermitKey(root, tenant, node, namespace)
	if policy {
		key = openWrtPolicyPermitKey(key, successor, operationID)
	} else if successor != 0 {
		key = openWrtSuccessorPermitKey(key, successor)
	}
	operation := blockOperationKey(root, tenant, operationID)
	if policy {
		operation = openWrtPolicyOperationKey(root, domain.NodeRecoveryScope{TenantID: tenant, NodeID: node, NamespaceID: namespace}, operationID)
	}
	resp, err := store.txn(ctx).Then(clientv3.OpGet(key), clientv3.OpGet(operation)).Commit()
	if err != nil {
		return empty, errors.Join(ErrBlockPermit, err)
	}
	permit, err := readBlockPermit(resp, key, tenant, node, namespace, operationID)
	if err != nil || !validBlockPermit(permit, epoch, time.Now()) ||
		!policy && ((successor != 0) != (permit.PreviousRevision != 0) || successor != 0 && successor != permit.TargetRevision) || policy && (permit.Platform != domain.InitialBlockOpenWrtPolicy || permit.TargetRevision != successor) {
		return empty, ErrBlockPermit
	}
	assignment := domain.InitialBlockAssignment{Permit: permit}
	if permit.ReleaseWorkID == "" {
		return assignment, nil
	}
	// readBlockPermit already checked the two response records and pinned
	// their same immutable transaction revision.
	proof, err := transactionReads(resp.Responses, 2)
	if err != nil {
		return empty, ErrBlockPermit
	}
	if permit.Platform == domain.InitialBlockOpenWrtFW4 {
		openwrt, err := store.readOpenWrtBlockAssignment(ctx, key, operation, permit, proof[0], proof[1])
		if err != nil {
			return empty, err
		}
		assignment.Artifact = openwrt.artifact
		assignment.OpenWrtPredecessor = openwrt.predecessor
		return assignment, nil
	}
	if permit.Platform == domain.InitialBlockOpenWrtPolicy {
		policy, err := store.readOpenWrtPolicyAssignment(ctx, key, operation, permit, proof[0], proof[1], false)
		return policy.InitialBlockAssignment, err
	}
	if permit.Platform == domain.InitialBlockOpenWrtRouted {
		routed, err := store.readOpenWrtRoutedAssignment(ctx, key, operation, permit, proof[0], proof[1])
		return routed.InitialBlockAssignment, err
	}
	keys := publishedBlockKeys(root, permit)
	published, err := store.txn(ctx).If(recordCondition(key, proof[0]), recordCondition(operation, proof[1])).
		Then(clientv3.OpGet(keys.current), clientv3.OpGet(releaseKey(keys))).Commit()
	if err != nil || !published.Succeeded {
		return empty, ErrBlockRelease
	}
	records, err := transactionReads(published.Responses, 2)
	if err != nil || !validBlockPermit(permit, epoch, time.Now()) {
		return empty, ErrBlockRelease
	}
	publication, err := readCurrentBlockPublication(permit, records[0], records[1])
	if err != nil {
		return empty, err
	}
	assignment.Artifact = publication.Artifact
	if publication.hasObject() {
		projected, err := store.txn(ctx).If(recordCondition(key, proof[0]), recordCondition(operation, proof[1]),
			recordCondition(keys.current, records[0]), recordCondition(releaseKey(keys), records[1])).
			Then(clientv3.OpGet(scopedBlockArtifactKey(key))).Commit()
		if err != nil || !projected.Succeeded || !validBlockPermit(permit, epoch, time.Now()) {
			return empty, ErrBlockRelease
		}
		rows, err := transactionReads(projected.Responses, 1)
		if err != nil {
			return empty, ErrBlockRelease
		}
		assignment.Artifact, err = readScopedBlockArtifact(permit, rows[0], proof[0])
		if err != nil {
			return empty, err
		}
	}
	return assignment, nil
}

// ReadSealedInitialBlock proves which assignment was present in the sealed
// intent checkpoint. Historic permits can identify the operation after expiry.
// This method provides no current execution authorization.
func (m *WriterMaintenance) ReadSealedInitialBlock(ctx context.Context, intent *clientv3.Client, root, tenant, node, namespace, operationID string) (domain.SealedBlockAssignment, error) {
	empty := domain.SealedBlockAssignment{}
	if !m.checkpointReady(ctx, root) || intent == nil || !sandboxNodeID(tenant) ||
		!sandboxNodeID(node) || !sandboxNodeID(namespace) || !sandboxNodeID(operationID) {
		return empty, ErrCheckpoint
	}
	checkpoint, exists, err := m.loadCheckpoint(ctx)
	if err != nil || !exists || checkpoint.IntentRoot != root {
		return empty, ErrCheckpoint
	}
	key := blockPermitKey(root, tenant, node, namespace)
	operation := blockOperationKey(root, tenant, operationID)
	mirror := writerHeadKey(root)
	read := func(ops ...clientv3.Op) (*clientv3.TxnResponse, error) {
		reply, err := intent.Txn(ctx).If(
			clientv3.Compare(clientv3.Value(mirror), "=", "maintenance:"+checkpoint.HeadDigest),
			clientv3.Compare(clientv3.LeaseValue(mirror), "=", 0),
		).Then(ops...).Commit()
		if err != nil || reply == nil || !reply.Succeeded || reply.Header == nil ||
			reply.Header.ClusterId != checkpoint.IntentID || reply.Header.Revision != checkpoint.ReadRevision {
			return nil, ErrCheckpoint
		}
		return reply, nil
	}
	reply, err := read(clientv3.OpGet(key), clientv3.OpGet(operation))
	if err != nil {
		return empty, err
	}
	permit, err := readBlockPermit(reply, key, tenant, node, namespace, operationID)
	if err != nil {
		return empty, err
	}
	if permit.Platform != "" {
		return empty, ErrBlockRelease
	}
	if _, valid := blockPermitExpiry(permit, checkpoint.Epoch); !valid {
		return empty, ErrBlockPermit
	}
	assignment := domain.SealedBlockAssignment{Permit: permit, CheckpointDigest: checkpoint.StateDigest}
	if permit.ReleaseWorkID != "" {
		release, err := read(clientv3.OpGet(releaseKey(publishedBlockKeys(root, permit))))
		if err != nil {
			return empty, err
		}
		records, err := transactionReads(release.Responses, 1)
		if err != nil {
			return empty, ErrCheckpoint
		}
		publication, err := readBlockPublication(permit, records[0])
		if err != nil {
			return empty, err
		}
		assignment.Artifact = publication.Artifact
		if publication.hasObject() {
			proof, err := transactionReads(reply.Responses, 2)
			if err != nil {
				return empty, ErrCheckpoint
			}
			projected, err := read(clientv3.OpGet(scopedBlockArtifactKey(key)))
			if err != nil {
				return empty, err
			}
			rows, err := transactionReads(projected.Responses, 1)
			if err != nil {
				return empty, ErrCheckpoint
			}
			assignment.Artifact, err = readScopedBlockArtifact(permit, rows[0], proof[0])
			if err != nil {
				return empty, err
			}
		}
	}
	fresh, exists, err := m.loadCheckpoint(ctx)
	if err != nil || !exists || fresh != checkpoint {
		return empty, ErrCheckpoint
	}
	return assignment, nil
}

func readBlockPermit(resp *clientv3.TxnResponse, key, tenant, node, namespace, operationID string) (domain.InitialBlockPermit, error) {
	empty := domain.InitialBlockPermit{}
	if resp == nil || !resp.Succeeded {
		return empty, ErrBlockPermit
	}
	records, err := transactionReads(resp.Responses, 2)
	if err != nil || !durableAuthRecord(records[0], 8<<10) || !immutableKV(records[0]) ||
		!durableAuthRecord(records[1], len(key)) || !immutableKV(records[1]) ||
		records[0].CreateRevision != records[1].CreateRevision || string(records[1].Value) != key {
		return empty, ErrBlockPermit
	}
	var permit domain.InitialBlockPermit
	if decode(records[0].Value, &permit) != nil || permit.TenantID != tenant || permit.NodeID != node ||
		permit.NamespaceID != namespace || permit.OperationID != operationID {
		return empty, ErrBlockPermit
	}
	return permit, nil
}

// IssueInitialBlockPermit records exactly one immutable first assignment per
// node namespace. Its operation ID is also reserved in the tenant globally.
// The caller is the trusted operator entry point using an active writer.
func (s *Store) IssueInitialBlockPermit(ctx context.Context, permit domain.InitialBlockPermit) error {
	if permit.Platform == domain.InitialBlockOpenWrtPolicy && strings.HasPrefix(permit.OperationID, openWrtPolicyAutoPrefix) {
		return ErrBlockPermit
	}
	return s.issueInitialBlockPermit(ctx, permit, nil, nil)
}

func (s *Store) issueInitialBlockPermit(ctx context.Context, permit domain.InitialBlockPermit, current *mvccpb.KeyValue, guards []clientv3.Cmp) error {
	if s == nil || s.writer == nil || ctx == nil || !validBlockPermit(permit, s.writer.epoch, time.Now()) {
		return ErrBlockPermit
	}
	data, err := json.Marshal(permit)
	if err != nil || len(data) > 8<<10 {
		return ErrBlockPermit
	}
	key := blockAssignmentKey(s.root, permit)
	operation := blockOperationKey(s.root, permit.TenantID, permit.OperationID)
	auto := permit.Platform == domain.InitialBlockOpenWrtPolicy && strings.HasPrefix(permit.OperationID, openWrtPolicyAutoPrefix)
	if auto {
		operation = openWrtPolicyOperationKey(s.root, permit.RecoveryScope(), permit.OperationID)
	}
	conditions := []clientv3.Cmp{
		clientv3.Compare(clientv3.Version(key), "=", 0),
		clientv3.Compare(clientv3.Version(operation), "=", 0),
	}
	conditions = append(conditions, guards...)
	writes := []clientv3.Op{clientv3.OpPut(key, string(data)), clientv3.OpPut(operation, key)}
	reads := []clientv3.Op{clientv3.OpGet(key), clientv3.OpGet(operation)}
	if permit.Platform == domain.InitialBlockOpenWrtPolicy {
		currentKey := openWrtPolicyCurrentKey(s.root, permit.RecoveryScope())
		conditions = append(conditions, recordCondition(currentKey, current))
		if auto {
			writes = append(writes, clientv3.OpPut(currentKey, string(data)))
		}
	}
	var projection []byte
	if permit.ReleaseWorkID != "" {
		proof, scoped, err := s.pinInitialBlockRelease(ctx, permit)
		if err != nil {
			return err
		}
		conditions = append(conditions, proof...)
		projection = scoped
		if len(projection) != 0 {
			artifactKey := scopedBlockArtifactKey(key)
			conditions = append(conditions, clientv3.Compare(clientv3.Version(artifactKey), "=", 0))
			writes = append(writes, clientv3.OpPut(artifactKey, string(projection)))
			reads = append(reads, clientv3.OpGet(artifactKey))
		}
	}
	if !validBlockPermit(permit, s.writer.epoch, time.Now()) {
		return ErrBlockPermit
	}
	resp, err := s.txn(ctx).If(conditions...).Then(writes...).Else(reads...).Commit()
	if err != nil || resp == nil {
		return ErrBlockPermit
	}
	if resp.Succeeded {
		return nil
	}
	records, err := transactionReads(resp.Responses, len(reads))
	if err == nil && immutableKV(records[0]) && immutableKV(records[1]) && records[0].CreateRevision == records[1].CreateRevision &&
		string(records[0].Value) == string(data) && string(records[1].Value) == key {
		if len(projection) != 0 && (!immutableKV(records[2]) || records[2].CreateRevision != records[0].CreateRevision || string(records[2].Value) != string(projection)) {
			return ErrBlockPermitConflict
		}
		return nil
	}
	return ErrBlockPermitConflict
}

func blockOperationKey(root, tenant, id string) string {
	return root + "/tenants/" + component(tenant) + "/block-operations/" + component(id)
}
