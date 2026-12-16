package domain

import "errors"

// SiteTrustVersion identifies the replicated site trust record.
const SiteTrustVersion = "switchyard.site-trust.v1"

// ErrSiteTrustInvalid reports a malformed site trust record.
var ErrSiteTrustInvalid = errors.New("site trust record is invalid")

// SiteTrust is an operator decision, replicated as intent: this site accepts
// the peer site's control-plane authority as a signer of node-facing artifacts
// and as the owner of node enrollments it issued. SiteID is the peer's
// configured site identifier, AuthorityID is the peer's writer-head authority
// identifier (stable across the peer's epoch rotations), and
// AuthorityPublicKeys are the peer's control-plane signing keys, in the same
// form as the node-side trust set. Revoked keeps the record so the change
// replicates and is auditable.
type SiteTrust struct {
	Version             string   `json:"version"`
	SiteID              string   `json:"siteId"`
	AuthorityID         string   `json:"authorityId"`
	AuthorityPublicKeys []string `json:"authorityPublicKeys,omitempty"`
	Revoked             bool     `json:"revoked,omitempty"`
}

func (t SiteTrust) Valid() bool {
	if t.Version != SiteTrustVersion || !inventoryID(t.SiteID) || !inventoryID(t.AuthorityID) || len(t.AuthorityPublicKeys) > 16 {
		return false
	}
	for i, key := range t.AuthorityPublicKeys {
		if _, _, err := NodeRecoveryPublicKey(key); err != nil || i > 0 && key <= t.AuthorityPublicKeys[i-1] {
			return false
		}
	}
	return true
}
