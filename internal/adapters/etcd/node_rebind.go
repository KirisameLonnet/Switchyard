package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
)

const maxNodeRebindRecord = 4 << 10

// nodeRebind is this site's own seal over a peer-issued enrollment. The
// replicated enrollment keeps the issuing site's authority; every operation
// that signs or checks under this site's writer epoch sees the enrollment as
// bound here only while a rebind record names the current local authority,
// the peer authority is still trusted, and the immutable identity facts
// (scope, receipt key, initial certificate) are the ones that were sealed. The
// record is never replicated: it is a derivative of the facts plus this
// site's epoch.
type nodeRebind struct {
	EnrollmentID       string                   `json:"enrollmentId"`
	Scope              domain.NodeRecoveryScope `json:"scope"`
	PeerAuthorityID    string                   `json:"peerAuthorityId"`
	LocalAuthorityID   string                   `json:"localAuthorityId"`
	LocalEpoch         string                   `json:"localEpoch"`
	LocalGeneration    uint64                   `json:"localGeneration"`
	ReceiptPublicKey   string                   `json:"receiptPublicKey"`
	InitialCertificate string                   `json:"initialCertificateSha256"`
}

func nodeRebindKey(root, tenant, id string) string {
	return root + "/tenants/" + component(tenant) + "/inventory/node-rebinds/" + id
}

func (s *Store) wantedRebind(record domain.NodeEnrollment) (nodeRebind, bool) {
	local := s.IdentityAuthority()
	if record.InitialCertificate == nil || local.ID == "" {
		return nodeRebind{}, false
	}
	return nodeRebind{EnrollmentID: record.ID, Scope: record.Scope, PeerAuthorityID: record.Authority.ID,
		LocalAuthorityID: local.ID, LocalEpoch: local.Epoch, LocalGeneration: local.Generation,
		ReceiptPublicKey: record.ReceiptPublicKey, InitialCertificate: record.InitialCertificate.SHA256()}, true
}

func decodeNodeRebind(row *mvccpb.KeyValue) (nodeRebind, bool) {
	var seal nodeRebind
	if !durableAuthRecord(row, maxNodeRebindRecord) || row.Lease != 0 || json.Unmarshal(row.Value, &seal) != nil {
		return nodeRebind{}, false
	}
	canonical, err := json.Marshal(seal)
	return seal, err == nil && bytes.Equal(canonical, row.Value)
}

// servedEnrollment returns the enrollment as this site serves it. A local
// enrollment is returned unchanged. A peer-issued one is returned only when
// the peer authority is trusted by a site trust record, and then with its
// authority replaced by the local one, after sealing it under the current
// local epoch. The returned conditions fail the caller's transaction if the
// trust or the seal changes. Callers that rewrite the enrollment record must
// not use this view.
func (s *Store) servedEnrollment(ctx context.Context, record domain.NodeEnrollment, checks []clientv3.Cmp) (domain.NodeEnrollment, []clientv3.Cmp, error) {
	if record.Authority == s.IdentityAuthority() {
		return record, checks, nil
	}
	trusted, trust, err := s.TrustedPeerAuthority(ctx, record.Authority.ID)
	if err != nil {
		return domain.NodeEnrollment{}, nil, err
	}
	want, ok := s.wantedRebind(record)
	if !trusted || !ok || record.Authority.ID == want.LocalAuthorityID {
		return domain.NodeEnrollment{}, nil, domain.ErrNodeEnrollmentDenied
	}
	key := nodeRebindKey(s.root, record.Spec.TenantID, record.ID)
	for range 2 {
		reply, err := s.txn(ctx).Then(clientv3.OpGet(key)).Commit()
		if err != nil {
			return domain.NodeEnrollment{}, nil, err
		}
		rows, err := transactionReads(reply.Responses, 1)
		if err != nil {
			return domain.NodeEnrollment{}, nil, err
		}
		if seal, valid := decodeNodeRebind(rows[0]); valid && seal == want {
			out := record
			out.Authority = s.IdentityAuthority()
			return out, append(append(checks, trust...), recordCondition(key, rows[0])), nil
		}
		raw, _ := json.Marshal(want)
		if _, err := s.txn(ctx).If(append(trust, recordCondition(key, rows[0]))...).Then(clientv3.OpPut(key, string(raw))).Commit(); err != nil {
			return domain.NodeEnrollment{}, nil, err
		}
	}
	return domain.NodeEnrollment{}, nil, domain.ErrNodeEnrollmentDenied
}

// servedEnrollmentForCertificate is the lookup used by every operation that
// serves a node on this site: inventory, route stages, policy execution and
// native import.
func (s *Store) servedEnrollmentForCertificate(ctx context.Context, certDigest string) (domain.NodeEnrollment, []clientv3.Cmp, error) {
	record, checks, err := s.enrollmentForCertificate(ctx, certDigest, true)
	if err != nil {
		return domain.NodeEnrollment{}, nil, err
	}
	return s.servedEnrollment(ctx, record, checks)
}

// LookupServedNodeCertificate returns the enrollment whose current certificate
// this is, provided the node is connected and served by this site's authority.
// It is evaluated for each node RPC.
func (s *Store) LookupServedNodeCertificate(ctx context.Context, certDigest string) (domain.NodeEnrollment, error) {
	record, checks, err := s.servedEnrollmentForCertificate(ctx, certDigest)
	if err != nil {
		return domain.NodeEnrollment{}, err
	}
	if record.Authority != s.IdentityAuthority() || record.State(time.Now()) != "connected" ||
		record.CurrentCertificate.SHA256() != certDigest {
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
