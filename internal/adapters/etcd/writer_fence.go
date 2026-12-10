package etcd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
	"switchyard/internal/observability"
)

// WriterHead is published by the independent recovery authority. Controller
// credentials have read-only access to this record and cannot issue epochs.
type WriterHead struct {
	AuthorityID        string                      `json:"authorityId"`
	Epoch              string                      `json:"epoch"`
	Generation         uint64                      `json:"generation"`
	State              string                      `json:"state"`
	IntentClusterID    uint64                      `json:"intentClusterId"`
	IntentRoot         string                      `json:"intentRoot,omitempty"`
	IntentServerKeys   []string                    `json:"intentServerKeySha256"`
	WriterCertificates []string                    `json:"writerCertificateSha256"`
	IdentityOrigin     *domain.IdentityOrigin      `json:"identityOrigin,omitempty"`
	KratosServerKeys   []string                    `json:"kratosServerKeySha256,omitempty"`
	RecoverySigners    []domain.NodeRecoverySigner `json:"recoverySigners,omitempty"`
	RoutedSigners      []domain.NodeRecoverySigner `json:"routedSigners,omitempty"`
}

var ErrWriterClosed = errors.New("authority is unavailable or this writer is fenced")

// WriterFence pins a controller process to one independently issued head. A
// process cannot move to another generation simply by observing a new head.
type WriterFence struct {
	client                  *clientv3.Client
	key                     string
	epoch                   string
	clusterID               uint64
	head                    WriterHead
	digest                  string
	revision                int64
	writerCertificateDigest string
	timeouts                Timeouts
}

func NewWriterFence(ctx context.Context, client *clientv3.Client, key string, clusterID uint64, authorityID, epoch string, writerCertificate tls.Certificate, timeouts Timeouts) (*WriterFence, error) {
	if ctx == nil || client == nil || key == "" || clusterID == 0 || authorityID == "" || epoch == "" || len(writerCertificate.Certificate) == 0 {
		return nil, ErrWriterClosed
	}
	fence := &WriterFence{client: client, key: key, epoch: epoch, clusterID: clusterID, timeouts: timeouts}
	head, revision, digest, err := fence.readHead(ctx)
	certificateDigest := sha256.Sum256(writerCertificate.Certificate[0])
	if err != nil || head.AuthorityID != authorityID || head.Epoch != epoch || head.State != "active" ||
		!slices.Contains(head.WriterCertificates, hex.EncodeToString(certificateDigest[:])) {
		return nil, ErrWriterClosed
	}
	fence.head, fence.digest, fence.revision = head, digest, revision
	fence.writerCertificateDigest = hex.EncodeToString(certificateDigest[:])
	return fence, nil
}

func (f *WriterFence) readHead(ctx context.Context) (WriterHead, int64, string, error) {
	var head WriterHead
	if f == nil || f.client == nil || ctx == nil {
		return head, 0, "", ErrWriterClosed
	}
	ctx, cancel := context.WithTimeout(ctx, f.timeouts.write())
	defer cancel()
	response, err := f.client.Txn(ctx).Then(clientv3.OpGet(f.key), clientv3.OpGet(writerEpochKey(f.key, f.epoch))).Commit()
	if err != nil || response == nil || response.Header == nil || response.Header.ClusterId != f.clusterID {
		return head, 0, "", ErrWriterClosed
	}
	records, err := transactionReads(response.Responses, 2)
	if err != nil || !durableAuthRecord(records[0], 16<<10) || !immutableKV(records[1]) {
		return head, 0, "", ErrWriterClosed
	}
	record, issuance := records[0], records[1]
	if !decodeWriterHead(record.Value, &head) || !validWriterHead(head, f.clusterID) || head.Epoch != f.epoch ||
		issuance.Lease != 0 || !validDigest(string(issuance.Value)) {
		return WriterHead{}, 0, "", ErrWriterClosed
	}
	if head.State == "maintenance" {
		// The closed head still references the issuance it retired.
		issued := head
		issued.State = "active"
		active, err := json.Marshal(issued)
		sum := sha256.Sum256(active)
		if err != nil || issuance.ModRevision >= record.ModRevision || string(issuance.Value) != hex.EncodeToString(sum[:]) {
			return WriterHead{}, 0, "", ErrWriterClosed
		}
		return head, record.ModRevision, string(issuance.Value), nil
	}
	sum := sha256.Sum256(record.Value)
	digest := hex.EncodeToString(sum[:])
	if issuance.ModRevision != record.ModRevision || string(issuance.Value) != digest {
		return WriterHead{}, 0, "", ErrWriterClosed
	}
	return head, record.ModRevision, digest, nil
}

func decodeWriterHead(raw []byte, head *WriterHead) bool {
	if json.Unmarshal(raw, head) != nil {
		return false
	}
	// Official issuances use one canonical encoding. Round-tripping keeps
	// the old rootless records readable and rejects alternate key shapes.
	canonical, err := json.Marshal(head)
	return err == nil && bytes.Equal(raw, canonical)
}

func validWriterHead(head WriterHead, authorityClusterID uint64) bool {
	if head.AuthorityID == "" || head.Epoch == "" || head.Generation == 0 || head.IntentClusterID == 0 || head.IntentClusterID == authorityClusterID ||
		(head.State != "active" && head.State != "maintenance") {
		return false
	}
	return (head.IntentRoot == "" || validAuthorityPath(head.IntentRoot)) &&
		(head.IdentityOrigin == nil || validIdentityOrigin(*head.IdentityOrigin)) &&
		(len(head.KratosServerKeys) == 0 || head.IdentityOrigin != nil && validDigests(head.KratosServerKeys)) &&
		(head.State != "active" || head.Generation == 1 || len(head.KratosServerKeys) != 0) &&
		validRecoverySigners(head.RecoverySigners) && validRoutedSigners(head.RoutedSigners) &&
		validDigests(head.IntentServerKeys) && validDigests(head.WriterCertificates)
}

func validDigests(digests []string) bool {
	if len(digests) == 0 || len(digests) > 128 {
		return false
	}
	for i, digest := range digests {
		if !validDigest(digest) || i > 0 && digest <= digests[i-1] {
			return false
		}
	}
	return true
}

// VerifyPeer augments normal CA and hostname verification on every intent
// cluster connection. A restored cluster must have a new epoch-specific key.
func (f *WriterFence) VerifyPeer(state tls.ConnectionState) error {
	if f == nil || len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 {
		return ErrWriterClosed
	}
	sum := sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo)
	if !slices.Contains(f.head.IntentServerKeys, hex.EncodeToString(sum[:])) {
		return ErrWriterClosed
	}
	return nil
}

func (f *WriterFence) check(ctx context.Context) error {
	head, revision, digest, err := f.readHead(ctx)
	if err != nil || head.State != "active" || digest != f.digest || revision != f.revision {
		return ErrWriterClosed
	}
	return nil
}

func writerHeadKey(root string) string { return root + "/authority/writer-head" }

func writerEpochKey(headKey, epoch string) string { return headKey + "/epochs/" + component(epoch) }

// NewFencedCommitStore requires both the pinned recovery head and its local
// mirror before opening the control plane. The mirror is compared in every
// transaction, including reads, idempotency lookups and retries.
func NewFencedCommitStore(ctx context.Context, client *clientv3.Client, root string, fence *WriterFence, timeouts Timeouts) (*Store, error) {
	if fence == nil {
		return nil, ErrWriterClosed
	}
	s, err := NewCommitStore(client, root)
	if err != nil {
		return nil, err
	}
	s.writer = fence
	s.timeouts = timeouts
	if err := s.CheckControlWriter(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

// Timeouts reports the bounded waits the store applies to every authority
// operation. Containers that assemble their own connections reuse the value.
func (s *Store) Timeouts() Timeouts {
	if s == nil {
		return Timeouts{}
	}
	return s.timeouts
}

// IntentMaintenance exposes the pinned intent client for raft leadership
// inspection. The client keeps its issued peer verification.
func (s *Store) IntentMaintenance() ClusterMaintenance {
	if s == nil || s.client == nil {
		return nil
	}
	return etcdCluster{s.client}
}

// RecoveryMaintenance exposes the independent authority client that issued the
// pinned head. It is only readable through this store, so a transfer still
// depends on a live, verified recovery connection.
func (s *Store) RecoveryMaintenance() ClusterMaintenance {
	if s == nil || s.writer == nil || s.writer.client == nil {
		return nil
	}
	return etcdCluster{s.writer.client}
}

// CheckControlWriter performs a quorum read guarded by both authority heads.
func (s *Store) CheckControlWriter(ctx context.Context) error {
	if s == nil || s.writer == nil || ctx == nil {
		return ErrWriterClosed
	}
	_, err := s.txn(ctx).Then(clientv3.OpGet(writerHeadKey(s.root))).Commit()
	return err
}

// CheckIdentityWriter verifies the independent admission boundary for
// identity operations, which can continue during an intent-only outage.
func (s *Store) CheckIdentityWriter(ctx context.Context) error {
	if s == nil || s.writer == nil {
		return ErrWriterClosed
	}
	return s.writer.CheckIdentityWriter(ctx, s.root)
}

func (f *WriterFence) CheckIdentityWriter(ctx context.Context, root string) error {
	if f == nil || ctx == nil || !validAuthorityPath(root) || f.head.IntentRoot != "" && f.head.IntentRoot != root {
		return ErrWriterClosed
	}
	return f.check(ctx)
}

func (f *WriterFence) IdentityOrigin() (domain.IdentityOrigin, bool) {
	if f == nil || f.head.IdentityOrigin == nil {
		return domain.IdentityOrigin{}, false
	}
	return *f.head.IdentityOrigin, true
}

func (s *Store) IdentityOrigin() (domain.IdentityOrigin, bool) {
	if s == nil {
		return domain.IdentityOrigin{}, false
	}
	return s.writer.IdentityOrigin()
}

func (f *WriterFence) IdentityAuthority() domain.IdentityAuthority {
	if f == nil || f.head.State != "active" {
		return domain.IdentityAuthority{}
	}
	return domain.IdentityAuthority{ID: f.head.AuthorityID, Epoch: f.head.Epoch, Generation: f.head.Generation}
}

func (s *Store) IdentityAuthority() domain.IdentityAuthority {
	if s == nil {
		return domain.IdentityAuthority{}
	}
	return s.writer.IdentityAuthority()
}

func (s *Store) IdentityProviderVerifier() func(tls.ConnectionState) error {
	if s == nil {
		return nil
	}
	return s.writer.IdentityProviderVerifier()
}

func (f *WriterFence) IdentityProviderVerifier() func(tls.ConnectionState) error {
	if f == nil || len(f.head.KratosServerKeys) == 0 {
		return nil
	}
	return InitialIntentPeerVerifier(WriterHead{IntentServerKeys: f.head.KratosServerKeys})
}

func (s *Store) txn(ctx context.Context) clientv3.Txn {
	if s.writer == nil {
		return s.client.Txn(ctx)
	}
	return &fencedTxn{ctx: ctx, store: s}
}

type fencedTxn struct {
	ctx     context.Context
	store   *Store
	compare []clientv3.Cmp
	success []clientv3.Op
	failure []clientv3.Op
}

func (t *fencedTxn) If(conditions ...clientv3.Cmp) clientv3.Txn {
	t.compare = append(t.compare, conditions...)
	return t
}

func (t *fencedTxn) Then(ops ...clientv3.Op) clientv3.Txn {
	t.success = append(t.success, ops...)
	return t
}

func (t *fencedTxn) Else(ops ...clientv3.Op) clientv3.Txn {
	t.failure = append(t.failure, ops...)
	return t
}

func (t *fencedTxn) Commit() (*clientv3.TxnResponse, error) {
	fence := t.store.writer
	if fence.head.IntentRoot != "" && fence.head.IntentRoot != t.store.root {
		return nil, ErrWriterClosed
	}
	if err := fence.check(t.ctx); err != nil {
		observability.Event("authority", "independent_check_failed")
		return nil, err
	}
	var enrollmentConditions []clientv3.Cmp
	if enrollment := t.store.enrollment; enrollment != nil {
		if !enrollment.live() {
			return nil, domain.ErrNodeEnrollmentDenied
		}
		enrollmentConditions = enrollment.guards
	}
	ctx, cancel := context.WithTimeout(t.ctx, t.store.timeouts.write())
	defer cancel()
	key := writerHeadKey(t.store.root)
	conditions := []clientv3.Cmp{clientv3.Compare(clientv3.Value(key), "=", fence.digest),
		clientv3.Compare(clientv3.LeaseValue(key), "=", 0)}
	response, err := t.store.client.Txn(ctx).If(append(conditions, enrollmentConditions...)...).
		Then(clientv3.OpTxn(t.compare, t.success, t.failure)).Commit()
	if err != nil {
		return nil, err
	}
	if response == nil || response.Header == nil || response.Header.ClusterId != fence.head.IntentClusterID ||
		!response.Succeeded || len(response.Responses) != 1 || response.Responses[0] == nil {
		observability.Event("authority", "mirror_check_failed")
		return nil, ErrWriterClosed
	}
	result := response.Responses[0].GetResponseTxn()
	// If the independent authority is lost after the request, the caller
	// receives an unknown outcome and must resolve it under an active head.
	if result == nil || fence.check(t.ctx) != nil {
		return nil, ErrWriterClosed
	}
	return &clientv3.TxnResponse{Header: response.Header, Succeeded: result.Succeeded, Responses: result.Responses}, nil
}
