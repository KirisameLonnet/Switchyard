package etcd

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

const maxNodeEnrollmentRecord = 16 << 10

func nodeEnrollmentPrefix(root, tenant string) string {
	return root + "/tenants/" + component(tenant) + "/inventory/node-enrollments/"
}

func nodeEnrollmentKey(root, tenant, id string) string {
	return nodeEnrollmentPrefix(root, tenant) + id
}

func nodeCertificateKey(root, digest string) string {
	return root + "/node-enrollment-certificates/" + digest
}

type nodeCertificateIndex struct {
	TenantID     string `json:"tenantId"`
	EnrollmentID string `json:"enrollmentId"`
}

func decodeNodeEnrollment(row *mvccpb.KeyValue, tenant, id string) (domain.NodeEnrollment, error) {
	var record domain.NodeEnrollment
	if row == nil {
		return record, domain.ErrNodeEnrollmentDenied
	}
	if !durableAuthRecord(row, maxNodeEnrollmentRecord) || row.Lease != 0 || json.Unmarshal(row.Value, &record) != nil ||
		!record.Valid() || record.Spec.TenantID != tenant || record.ID != id ||
		record.ID != domain.NodeEnrollmentID(tenant, record.ActorID, record.Spec.OperationID) {
		return domain.NodeEnrollment{}, ErrInventoryState
	}
	canonical, err := json.Marshal(record)
	if err != nil || !bytes.Equal(canonical, row.Value) {
		return domain.NodeEnrollment{}, ErrInventoryState
	}
	return record, nil
}

func (s *Store) nodeEnrollmentAuthorization(fence domain.AuthFencePreconditions, tenant, actor string) (controller.AtomicCommit, commitKeys, []clientv3.Cmp, error) {
	if s == nil || s.writer == nil || !sandboxNodeID(tenant) || !sandboxNodeID(actor) {
		return controller.AtomicCommit{}, commitKeys{}, nil, controller.ErrInvalidRequest
	}
	if fence.TenantID != tenant || fence.AuthorityEpoch != s.writer.head.Epoch || fence.FenceRevision == 0 || fence.FenceRevision > math.MaxInt64 ||
		fence.EpochRevision == 0 || fence.EpochRevision > math.MaxInt64 {
		return controller.AtomicCommit{}, commitKeys{}, nil, controller.ErrAuthorizationUnknown
	}
	request := controller.AtomicCommit{TenantID: tenant, ActorID: actor, ResourceID: tenant, AuthorizationFence: fence}
	keys := keysFor(s.root, request, 0, "")
	return request, keys, s.authConditions(keys, fence), nil
}

func (s *Store) readAuthorizedNodeEnrollment(ctx context.Context, tenant, id, actor string, fence domain.AuthFencePreconditions) (*mvccpb.KeyValue, []clientv3.Cmp, error) {
	if !domain.ValidNodeEnrollmentID(id) {
		return nil, nil, domain.ErrNodeEnrollmentInvalid
	}
	request, keys, conditions, err := s.nodeEnrollmentAuthorization(fence, tenant, actor)
	if err != nil {
		return nil, nil, err
	}
	key := nodeEnrollmentKey(s.root, tenant, id)
	response, err := s.txn(ctx).If(conditions...).Then(clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch), clientv3.OpGet(key)).Commit()
	if err != nil {
		return nil, nil, err
	}
	if !response.Succeeded {
		return nil, nil, controller.ErrAuthorizationChanged
	}
	rows, err := transactionReads(response.Responses, 3)
	if err != nil || !validFence(rows[0], rows[1], request) {
		return nil, nil, controller.ErrAuthorizationUnknown
	}
	return rows[2], append(conditions, recordCondition(key, rows[2])), nil
}

// CreateNodeEnrollment reserves one ID and access credential for the exact
// authorized operation. A replay never returns the original credential.
func (s *Store) CreateNodeEnrollment(ctx context.Context, actor string, fence domain.AuthFencePreconditions, spec domain.NodeEnrollmentSpec, credentialHash string) (domain.NodeEnrollment, bool, error) {
	var empty domain.NodeEnrollment
	if !spec.Valid() || !validDigest(credentialHash) {
		return empty, false, domain.ErrNodeEnrollmentInvalid
	}
	id := domain.NodeEnrollmentID(spec.TenantID, actor, spec.OperationID)
	for range 2 {
		row, conditions, err := s.readAuthorizedNodeEnrollment(ctx, spec.TenantID, id, actor, fence)
		if err != nil {
			return empty, false, err
		}
		if row != nil {
			record, err := decodeNodeEnrollment(row, spec.TenantID, id)
			if err != nil {
				return empty, false, err
			}
			if record.Spec != spec || record.ActorID != actor || record.Authority != s.IdentityAuthority() {
				return empty, false, domain.ErrNodeEnrollmentConflict
			}
			return record, false, nil
		}
		record := domain.NodeEnrollment{
			Version: domain.NodeEnrollmentVersion, ID: id, Scope: domain.NodeRecoveryScope{TenantID: spec.TenantID, NodeID: "node-" + id, NamespaceID: spec.NamespaceID},
			Spec: spec, ActorID: actor, Authority: s.IdentityAuthority(), CredentialSHA256: credentialHash,
			GrantFenceRevision: fence.FenceRevision, GrantEpochRevision: fence.EpochRevision,
			ExpiresAt: time.Now().UTC().Add(domain.NodeEnrollmentLifetime),
		}
		if !record.Valid() {
			return empty, false, domain.ErrNodeEnrollmentInvalid
		}
		saved, err := s.writeNodeEnrollment(ctx, record, conditions, nil)
		if err != nil || saved {
			return record, saved, err
		}
	}
	return empty, false, controller.ErrAuthorizationChanged
}

func (s *Store) ReadAuthorizedNodeEnrollment(ctx context.Context, tenant, id, actor string, fence domain.AuthFencePreconditions) (domain.NodeEnrollment, bool, error) {
	row, conditions, err := s.readAuthorizedNodeEnrollment(ctx, tenant, id, actor, fence)
	if err != nil {
		return domain.NodeEnrollment{}, false, err
	}
	record, err := decodeNodeEnrollment(row, tenant, id)
	if err != nil || record.State(time.Now()) != "connected" || record.Authority != s.IdentityAuthority() {
		return record, false, err
	}
	// A certificate issuance is not evidence that the node has sent anything
	// over its authenticated session. Inventory creates this marker atomically
	// with the first verified native observation.
	nodeBoot := inventoryKeys(s.root, domain.InventoryObservationScope{NodeRecoveryScope: record.Scope}, domain.InventorySource{}).nodeBoot
	reply, err := s.txn(ctx).If(conditions...).Then(clientv3.OpGet(nodeBoot)).Commit()
	if err != nil {
		return domain.NodeEnrollment{}, false, err
	}
	if !reply.Succeeded {
		return domain.NodeEnrollment{}, false, controller.ErrAuthorizationChanged
	}
	rows, err := transactionReads(reply.Responses, 1)
	if err != nil {
		return domain.NodeEnrollment{}, false, err
	}
	_, ready := decodeInventoryNodeBoot(rows[0])
	return record, ready, nil
}

func (s *Store) CancelNodeEnrollment(ctx context.Context, tenant, id, actor string, fence domain.AuthFencePreconditions) (domain.NodeEnrollment, error) {
	row, checks, err := s.readAuthorizedNodeEnrollment(ctx, tenant, id, actor, fence)
	if err != nil {
		return domain.NodeEnrollment{}, err
	}
	record, err := decodeNodeEnrollment(row, tenant, id)
	if err != nil {
		return domain.NodeEnrollment{}, err
	}
	if record.Authority != s.IdentityAuthority() || record.InitialCertificate != nil {
		return domain.NodeEnrollment{}, domain.ErrNodeEnrollmentConflict
	}
	if record.Cancelled {
		return record, nil
	}
	record.Cancelled = true
	saved, err := s.writeNodeEnrollment(ctx, record, checks, nil)
	if err != nil {
		return domain.NodeEnrollment{}, err
	}
	if !saved {
		return domain.NodeEnrollment{}, domain.ErrNodeEnrollmentConflict
	}
	return record, nil
}

func (s *Store) readNodeEnrollment(ctx context.Context, tenant, id string) (domain.NodeEnrollment, []clientv3.Cmp, error) {
	if s == nil || s.writer == nil || !sandboxNodeID(tenant) || !domain.ValidNodeEnrollmentID(id) {
		return domain.NodeEnrollment{}, nil, domain.ErrNodeEnrollmentInvalid
	}
	key := nodeEnrollmentKey(s.root, tenant, id)
	reply, err := s.txn(ctx).Then(clientv3.OpGet(key)).Commit()
	if err != nil {
		return domain.NodeEnrollment{}, nil, err
	}
	rows, err := transactionReads(reply.Responses, 1)
	if err != nil {
		return domain.NodeEnrollment{}, nil, err
	}
	record, err := decodeNodeEnrollment(rows[0], tenant, id)
	return record, []clientv3.Cmp{recordCondition(key, rows[0])}, err
}

func (s *Store) authorizedNodeRedemption(ctx context.Context, tenant, id, hash string, platform domain.NodeEnrollmentPlatform, receiptKey, csrHash string) (domain.NodeEnrollment, []clientv3.Cmp, error) {
	record, checks, err := s.readNodeEnrollment(ctx, tenant, id)
	if err != nil {
		return domain.NodeEnrollment{}, nil, err
	}
	if record.Authority != s.IdentityAuthority() || record.Spec.Platform != platform || record.Cancelled || record.Disabled ||
		subtle.ConstantTimeCompare([]byte(record.CredentialSHA256), []byte(hash)) != 1 ||
		!time.Now().Before(record.ExpiresAt) {
		return domain.NodeEnrollment{}, nil, domain.ErrNodeEnrollmentDenied
	}
	fence := domain.AuthFencePreconditions{TenantID: tenant, AuthorityEpoch: record.Authority.Epoch, FenceRevision: record.GrantFenceRevision, EpochRevision: record.GrantEpochRevision}
	req, keys, auth, err := s.nodeEnrollmentAuthorization(fence, tenant, record.ActorID)
	if err != nil {
		return domain.NodeEnrollment{}, nil, err
	}
	checks = append(checks, auth...)
	reply, err := s.txn(ctx).If(checks...).Then(clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch)).Commit()
	if err != nil {
		return domain.NodeEnrollment{}, nil, err
	}
	if !reply.Succeeded {
		return domain.NodeEnrollment{}, nil, domain.ErrNodeEnrollmentDenied
	}
	rows, err := transactionReads(reply.Responses, 2)
	if err != nil || !validFence(rows[0], rows[1], req) {
		return domain.NodeEnrollment{}, nil, domain.ErrNodeEnrollmentDenied
	}
	if record.InitialCertificate != nil && (record.ReceiptPublicKey != receiptKey ||
		record.InitialCertificate.CSRSHA256 != csrHash || record.PreviousCertificate != "") {
		return domain.NodeEnrollment{}, nil, domain.ErrNodeEnrollmentDenied
	}
	return record, checks, nil
}

// RedeemNodeEnrollment signs only after validating the credential and writes
// one durable identity. The immutable key proving the receipt signature is
// separate from the replaceable transport certificate.
func (s *Store) RedeemNodeEnrollment(ctx context.Context, tenant, id, hash string, platform domain.NodeEnrollmentPlatform,
	receiptKey, csrHash string, issue func(domain.NodeRecoveryScope) (domain.EnrolledNodeCertificate, error),
) (domain.NodeEnrollment, error) {
	for range 2 {
		record, checks, err := s.authorizedNodeRedemption(ctx, tenant, id, hash, platform, receiptKey, csrHash)
		if err != nil {
			return domain.NodeEnrollment{}, err
		}
		if record.InitialCertificate != nil {
			return record, nil
		}
		cert, err := issue(record.Scope)
		if err != nil {
			return domain.NodeEnrollment{}, err
		}
		if !cert.Valid() || cert.CSRSHA256 != csrHash || !time.Now().Before(record.ExpiresAt) {
			return domain.NodeEnrollment{}, domain.ErrNodeEnrollmentDenied
		}
		record.ReceiptPublicKey = receiptKey
		record.InitialCertificate, record.CurrentCertificate = &cert, &cert
		saved, err := s.writeNodeEnrollment(ctx, record, checks, &cert)
		if err != nil || saved {
			return record, err
		}
	}
	return domain.NodeEnrollment{}, domain.ErrNodeEnrollmentConflict
}

func (s *Store) writeNodeEnrollment(ctx context.Context, record domain.NodeEnrollment, conditions []clientv3.Cmp, newCert *domain.EnrolledNodeCertificate) (bool, error) {
	if !record.Valid() {
		return false, domain.ErrNodeEnrollmentInvalid
	}
	raw, err := json.Marshal(record)
	if err != nil || len(raw) > maxNodeEnrollmentRecord {
		return false, domain.ErrNodeEnrollmentInvalid
	}
	writes := []clientv3.Op{clientv3.OpPut(nodeEnrollmentKey(s.root, record.Spec.TenantID, record.ID), string(raw))}
	if newCert != nil {
		key := nodeCertificateKey(s.root, newCert.SHA256())
		index, _ := json.Marshal(nodeCertificateIndex{TenantID: record.Spec.TenantID, EnrollmentID: record.ID})
		conditions = append(conditions, clientv3.Compare(clientv3.Version(key), "=", 0))
		writes = append(writes, clientv3.OpPut(key, string(index)))
	}
	result, err := s.txn(ctx).If(conditions...).Then(writes...).Commit()
	if err != nil {
		return false, err
	}
	return result.Succeeded, nil
}

func (s *Store) nodeEnrollmentForCertificate(ctx context.Context, certDigest string) (domain.NodeEnrollment, []clientv3.Cmp, error) {
	return s.enrollmentForCertificate(ctx, certDigest, false)
}

// enrollmentForCertificate resolves the enrollment behind a certificate. With
// acceptPeer it also admits an enrollment issued by a peer site whose authority
// a replicated site trust record names; every operation that signs, seals or
// rewrites state under the local epoch keeps acceptPeer false.
func (s *Store) enrollmentForCertificate(ctx context.Context, certDigest string, acceptPeer bool) (domain.NodeEnrollment, []clientv3.Cmp, error) {
	if s == nil || s.writer == nil || !validDigest(certDigest) {
		return domain.NodeEnrollment{}, nil, domain.ErrNodeEnrollmentDenied
	}
	key := nodeCertificateKey(s.root, certDigest)
	got, err := s.txn(ctx).Then(clientv3.OpGet(key)).Commit()
	if err != nil {
		return domain.NodeEnrollment{}, nil, err
	}
	rows, err := transactionReads(got.Responses, 1)
	var index nodeCertificateIndex
	if err != nil {
		return domain.NodeEnrollment{}, nil, err
	}
	if rows[0] == nil {
		return domain.NodeEnrollment{}, nil, domain.ErrNodeEnrollmentDenied
	}
	if !immutableKV(rows[0]) || !durableAuthRecord(rows[0], 4096) || rows[0].Lease != 0 || decode(rows[0].Value, &index) != nil {
		return domain.NodeEnrollment{}, nil, ErrInventoryState
	}
	record, checks, err := s.readNodeEnrollment(ctx, index.TenantID, index.EnrollmentID)
	if err != nil {
		return domain.NodeEnrollment{}, nil, err
	}
	if record.Disabled || record.State(time.Now()) != "connected" {
		return domain.NodeEnrollment{}, nil, domain.ErrNodeEnrollmentDenied
	}
	if record.Authority != s.IdentityAuthority() {
		trusted := false
		if acceptPeer {
			var trust []clientv3.Cmp
			if trusted, trust, err = s.TrustedPeerAuthority(ctx, record.Authority.ID); err != nil {
				return domain.NodeEnrollment{}, nil, err
			}
			checks = append(checks, trust...)
		}
		if !trusted {
			return domain.NodeEnrollment{}, nil, domain.ErrNodeEnrollmentDenied
		}
	}
	return record, append(checks, recordCondition(key, rows[0])), nil
}

// LookupEnrolledNodeCertificate is evaluated for each node RPC, including
// requests on an already established mTLS connection after certificate
// replacement or revocation.
func (s *Store) LookupEnrolledNodeCertificate(ctx context.Context, certDigest string) (domain.NodeEnrollment, error) {
	record, checks, err := s.enrollmentForCertificate(ctx, certDigest, true)
	if err != nil {
		return domain.NodeEnrollment{}, err
	}
	if record.CurrentCertificate.SHA256() != certDigest {
		return domain.NodeEnrollment{}, domain.ErrNodeEnrollmentDenied
	}
	reply, err := s.txn(ctx).If(checks...).Then(clientv3.OpGet(nodeCertificateKey(s.root, certDigest))).Commit()
	if err != nil {
		return domain.NodeEnrollment{}, err
	}
	if !reply.Succeeded {
		return domain.NodeEnrollment{}, domain.ErrNodeEnrollmentDenied
	}
	return record, nil
}

// RotateEnrolledNodeCertificate accepts only the current certificate's mTLS
// owner. The immediately preceding certificate can only retrieve an exact
// retry of its own replacement, never serve another node operation.
func (s *Store) RotateEnrolledNodeCertificate(ctx context.Context, certDigest, csrHash string,
	issue func(domain.NodeRecoveryScope) (domain.EnrolledNodeCertificate, error),
) (domain.NodeEnrollment, error) {
	for range 2 {
		record, checks, err := s.nodeEnrollmentForCertificate(ctx, certDigest)
		if err != nil {
			return domain.NodeEnrollment{}, err
		}
		current := record.CurrentCertificate
		if current.SHA256() != certDigest {
			if record.PreviousCertificate == certDigest && current.CSRSHA256 == csrHash {
				reply, err := s.txn(ctx).If(checks...).Then(clientv3.OpGet(nodeCertificateKey(s.root, certDigest))).Commit()
				if err != nil {
					return domain.NodeEnrollment{}, err
				}
				if reply.Succeeded {
					return record, nil
				}
			}
			return domain.NodeEnrollment{}, domain.ErrNodeEnrollmentDenied
		}
		if current.CSRSHA256 == csrHash {
			return domain.NodeEnrollment{}, domain.ErrNodeEnrollmentConflict
		}
		cert, err := issue(record.Scope)
		if err != nil {
			return domain.NodeEnrollment{}, err
		}
		if !cert.Valid() || cert.CSRSHA256 != csrHash {
			return domain.NodeEnrollment{}, domain.ErrNodeEnrollmentInvalid
		}
		record.PreviousCertificate, record.CurrentCertificate = certDigest, &cert
		saved, err := s.writeNodeEnrollment(ctx, record, checks, &cert)
		if err != nil || saved {
			return record, err
		}
	}
	return domain.NodeEnrollment{}, domain.ErrNodeEnrollmentConflict
}

func (s *Store) nodeEnrollmentForScope(ctx context.Context, scope domain.NodeRecoveryScope) (domain.NodeEnrollment, []clientv3.Cmp, error) {
	record, conditions, err := s.readNodeEnrollment(ctx, scope.TenantID, strings.TrimPrefix(scope.NodeID, "node-"))
	if err != nil || record.Scope != scope || record.CurrentCertificate == nil {
		if err == nil || errors.Is(err, domain.ErrNodeEnrollmentInvalid) {
			err = domain.ErrNodeEnrollmentDenied
		}
		return domain.NodeEnrollment{}, nil, err
	}
	// A peer-issued enrollment is seen as bound here only when it is trusted and
	// sealed; otherwise the record is returned as issued so that callers keep
	// treating it as foreign.
	if served, checks, err := s.servedEnrollment(ctx, record, conditions); err == nil {
		return served, checks, nil
	} else if !errors.Is(err, domain.ErrNodeEnrollmentDenied) {
		return domain.NodeEnrollment{}, nil, err
	}
	return record, conditions, nil
}

func (s *Store) activeInventorySigner(ctx context.Context, scope domain.NodeRecoveryScope) (domain.NodeRecoverySigner, []clientv3.Cmp, error) {
	signer, conditions, active, err := s.inventoryObservationSigner(ctx, scope)
	if err != nil {
		return domain.NodeRecoverySigner{}, nil, err
	}
	if !active {
		return domain.NodeRecoverySigner{}, nil, domain.ErrInventoryObservation
	}
	return signer, conditions, nil
}

// Historical inventory keeps the original receipt key after transport
// credentials expire or are revoked, but its view can no longer be fresh.
func (s *Store) inventoryObservationSigner(ctx context.Context, scope domain.NodeRecoveryScope) (domain.NodeRecoverySigner, []clientv3.Cmp, bool, error) {
	if signer, ok := s.writer.head.routedSigner(scope); ok {
		return signer, nil, true, nil
	}
	record, checks, err := s.nodeEnrollmentForScope(ctx, scope)
	if err != nil {
		return domain.NodeRecoverySigner{}, nil, false, err
	}
	return record.ReceiptSigner(), checks, record.Authority == s.IdentityAuthority() && record.State(time.Now()) == "connected", nil
}
