package postgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"
	"switchyard/internal/auth/login"
	oidc "switchyard/internal/auth/oidc"
)

// ErrSessionInactive covers a missing, expired or revoked session without
// distinguishing these cases. Backend and consistency failures are separate.
var ErrSessionInactive = errors.New("session inactive")

// sessionTag authenticates immutable row identity and expiry. Revocation is
// intentionally mutable and is NOT protected against a database writer that
// clears it, nor against whole-database rollback; production remains disabled.
func (s *Store) sessionTag(id login.Digest, identity oidc.Identity, expiry time.Time) [sha256.Size]byte {
	mac := hmac.New(sha256.New, s.sessionMACKey[:])
	_, _ = mac.Write([]byte("switchyard/session/v1"))
	_, _ = mac.Write(id[:])
	for _, value := range []string{identity.Issuer, identity.Subject, identity.ClientID} {
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], uint32(len(value)))
		_, _ = mac.Write(length[:])
		_, _ = mac.Write([]byte(value))
	}
	var timestamp [8]byte
	binary.BigEndian.PutUint64(timestamp[:], uint64(expiry.UnixMicro()))
	_, _ = mac.Write(timestamp[:])
	var out [sha256.Size]byte
	copy(out[:], mac.Sum(nil))
	return out
}

// sessionIdentityValid matches the restricted OIDC verifier's output. This
// validates stored structure; it does not authenticate a database row.
func sessionIdentityValid(v oidc.Identity) bool {
	if len(v.Issuer) == 0 || len(v.Issuer) > 2048 || strings.TrimSpace(v.Issuer) != v.Issuer {
		return false
	}
	u, err := url.Parse(v.Issuer)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	if len(v.Subject) == 0 || len(v.Subject) > 255 || strings.TrimSpace(v.Subject) != v.Subject {
		return false
	}
	for i := 0; i < len(v.Subject); i++ {
		if v.Subject[i] < 0x20 || v.Subject[i] > 0x7e {
			return false
		}
	}
	if len(v.ClientID) == 0 || len(v.ClientID) > 1024 || strings.TrimSpace(v.ClientID) != v.ClientID {
		return false
	}
	for _, r := range v.ClientID {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// Get reads the active session corresponding to an already-hashed opaque
// cookie; raw cookies are never accepted. Missing, expired and revoked are
// indistinguishable. This lookup establishes identity only, not authorization.
// A concurrent request which linearized before Revoke may still continue.
// It requires a primary database and does not provide restore-safe revocation,
// clock rollback protection, caching, or immediate external IdP revocation.
func (s *SessionStore) Get(ctx context.Context, id login.Digest) (login.Session, error) {
	var out login.Session
	if s == nil || !validCtx(ctx, s.parent) {
		return out, ErrUnavailable
	}
	if id == (login.Digest{}) {
		return out, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	tx, err := s.parent.pool.Begin(ctx)
	if err != nil {
		return out, ErrUnavailable
	}
	defer rollback(tx)
	if _, _, err = lockMeta(ctx, tx); err != nil {
		return out, ErrUnavailable
	}
	// Wait for row locks before evaluating DB wall-clock expiry.
	var exists int
	err = tx.QueryRow(ctx, `SELECT 1 FROM switchyard_login.sessions WHERE id=$1 FOR UPDATE`, id[:]).Scan(&exists)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, ErrSessionInactive
	}
	if err != nil {
		return out, ErrUnavailable
	}
	var v login.Session
	var tag []byte
	err = tx.QueryRow(ctx, `SELECT CASE WHEN octet_length(issuer) BETWEEN 1 AND 2048 THEN issuer ELSE NULL END,
 CASE WHEN octet_length(subject) BETWEEN 1 AND 255 THEN subject ELSE NULL END,
 CASE WHEN octet_length(client_id) BETWEEN 1 AND 1024 THEN client_id ELSE NULL END, expires_at,
 CASE WHEN octet_length(auth_tag)=32 THEN auth_tag ELSE NULL END
 FROM switchyard_login.sessions WHERE id=$1 AND revoked_at IS NULL AND expires_at > clock_timestamp()`, id[:]).Scan(&v.Identity.Issuer, &v.Identity.Subject, &v.Identity.ClientID, &v.ExpiresAt, &tag)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, ErrSessionInactive
	}
	if err != nil || !sessionIdentityValid(v.Identity) {
		return out, ErrUnavailable
	}
	expected := s.parent.sessionTag(id, v.Identity, v.ExpiresAt)
	if !hmac.Equal(tag, expected[:]) {
		return out, ErrUnavailable
	}
	if err = commit(ctx, tx); err != nil {
		return out, ErrUnavailable
	}
	v.ID = id
	return v, nil
}

// Revoke is idempotent and does not disclose whether a digest exists. The row
// remains as a tombstone until expiry; an uncertain commit returns an error and
// must not be treated as proof of revocation. This is not logout or CSRF logic.
func (s *SessionStore) Revoke(ctx context.Context, id login.Digest) error {
	if s == nil || !validCtx(ctx, s.parent) {
		return ErrUnavailable
	}
	if id == (login.Digest{}) {
		return ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	tx, err := s.parent.pool.Begin(ctx)
	if err != nil {
		return ErrUnavailable
	}
	defer rollback(tx)
	if _, _, err = lockMeta(ctx, tx); err != nil {
		return ErrUnavailable
	}
	_, err = tx.Exec(ctx, `UPDATE switchyard_login.sessions SET revoked_at=clock_timestamp() WHERE id=$1 AND revoked_at IS NULL`, id[:])
	if err != nil {
		return ErrUnavailable
	}
	return commit(ctx, tx)
}
