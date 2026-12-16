package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
)

const maxSiteTrustRecord = 8 << 10

func siteTrustPrefix(root string) string { return root + "/site-trust/" }

func siteTrustKey(root, siteID string) string { return siteTrustPrefix(root) + component(siteID) }

// PutSiteTrust stores the trust decision about a peer site. The record is
// replicated intent: the operator writes it at one site and it reaches the
// other, which is how both sites come to accept each other's authority.
// localSite is this site's own identifier; a site never trusts itself by
// record, since its own authority is already the writer head.
func (s *Store) PutSiteTrust(ctx context.Context, localSite string, trust domain.SiteTrust) error {
	if s == nil || s.writer == nil || ctx == nil || !trust.Valid() || trust.SiteID == localSite || trust.AuthorityID == s.IdentityAuthority().ID {
		return domain.ErrSiteTrustInvalid
	}
	raw, err := json.Marshal(trust)
	if err != nil || len(raw) > maxSiteTrustRecord {
		return domain.ErrSiteTrustInvalid
	}
	_, err = s.txn(ctx).Then(clientv3.OpPut(siteTrustKey(s.root, trust.SiteID), string(raw))).Commit()
	return err
}

func decodeSiteTrust(row *mvccpb.KeyValue, root string) (domain.SiteTrust, bool) {
	var trust domain.SiteTrust
	if !durableAuthRecord(row, maxSiteTrustRecord) || row.Lease != 0 || json.Unmarshal(row.Value, &trust) != nil || !trust.Valid() ||
		string(row.Key) != siteTrustKey(root, trust.SiteID) {
		return domain.SiteTrust{}, false
	}
	canonical, err := json.Marshal(trust)
	return trust, err == nil && bytes.Equal(canonical, row.Value)
}

// siteTrustRecords reads every well-formed trust record together with
// conditions that fail the surrounding transaction if any record changes.
// Malformed records are ignored: they grant nothing.
func (s *Store) siteTrustRecords(ctx context.Context) ([]domain.SiteTrust, []clientv3.Cmp, error) {
	if s == nil || s.writer == nil || ctx == nil {
		return nil, nil, ErrWriterClosed
	}
	prefix := siteTrustPrefix(s.root)
	reply, err := s.txn(ctx).Then(clientv3.OpGet(prefix, clientv3.WithPrefix(), clientv3.WithLimit(64))).Commit()
	if err != nil {
		return nil, nil, err
	}
	rows := reply.Responses[0].GetResponseRange()
	var trusts []domain.SiteTrust
	var conditions []clientv3.Cmp
	for _, row := range rows.Kvs {
		conditions = append(conditions, recordCondition(string(row.Key), row))
		if trust, ok := decodeSiteTrust(row, s.root); ok {
			trusts = append(trusts, trust)
		}
	}
	return trusts, conditions, nil
}

// TrustedPeerAuthority reports whether an unrevoked trust record names the
// authority ID, and the conditions that keep that answer valid in a later
// transaction. The local authority is never reported here; callers compare it
// directly.
func (s *Store) TrustedPeerAuthority(ctx context.Context, authorityID string) (bool, []clientv3.Cmp, error) {
	trusts, conditions, err := s.siteTrustRecords(ctx)
	if err != nil {
		return false, nil, err
	}
	trusted := slices.ContainsFunc(trusts, func(t domain.SiteTrust) bool { return !t.Revoked && t.AuthorityID == authorityID })
	return trusted, conditions, nil
}

// TrustedAuthorityPublicKeys is the control-plane signing key set a node
// should accept from the peer sites this site trusts, sorted and de-duplicated.
func (s *Store) TrustedAuthorityPublicKeys(ctx context.Context) ([]string, error) {
	trusts, _, err := s.siteTrustRecords(ctx)
	if err != nil {
		return nil, err
	}
	var keys []string
	for _, trust := range trusts {
		if !trust.Revoked {
			keys = append(keys, trust.AuthorityPublicKeys...)
		}
	}
	slices.Sort(keys)
	return slices.Compact(keys), nil
}

// ListSiteTrust returns every well-formed trust record, revoked ones included.
func (s *Store) ListSiteTrust(ctx context.Context) ([]domain.SiteTrust, error) {
	trusts, _, err := s.siteTrustRecords(ctx)
	return trusts, err
}
