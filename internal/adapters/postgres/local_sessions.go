package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"strconv"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"switchyard/internal/auth/oryauth"
	"switchyard/internal/domain"
)

type LocalSessions struct {
	pool      *pgxpool.Pool
	namespace string
	scope     uuid.UUID
	legacy    bool
}

var _ oryauth.SessionLedger = (*LocalSessions)(nil)

func NewLocalSessions(pool *pgxpool.Pool, namespace string, authority domain.IdentityAuthority) (*LocalSessions, error) {
	if pool == nil || len(namespace) == 0 || len(namespace) > 256 || authority.ID == "" || authority.Epoch == "" || authority.Generation == 0 {
		return nil, ErrInvalid
	}
	h := sha256.New()
	for _, text := range []string{"switchyard.local-session-admission.v1", namespace, authority.ID, authority.Epoch, strconv.FormatUint(authority.Generation, 10)} {
		writeIdentityPart(h, []byte(text))
	}
	return &LocalSessions{pool: pool, namespace: namespace, scope: uuid.UUID(h.Sum(nil)[:16]), legacy: authority.Generation == 1}, nil
}

// admissionID keeps existing first-generation registrations readable. A
// successor stores and searches only its own derived keys, including when
// resolving an interrupted password change. The backup schema is unchanged.
func (s *LocalSessions) admissionID(session oryauth.SessionRef) (string, error) {
	id, err := uuid.Parse(session.ID)
	if err != nil || id == uuid.Nil || id.String() != session.ID {
		return "", oryauth.ErrInactive
	}
	if s.legacy {
		return session.ID, nil
	}
	return uuid.NewHash(sha256.New(), s.scope, id[:], 8).String(), nil
}

// Ready fixes the identity realm across replicas. A mismatched configuration
// cannot claim the database even if no session has been admitted yet.
func (s *LocalSessions) Ready(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	if _, err := s.pool.Exec(ctx, `SELECT pending_password_flow, pending_password_session,
		completed_password_flow, completed_password_session, pending_password_reset, pending_password_scope
		FROM switchyard_identity.local_accounts WHERE false`); err != nil {
		return ErrUnavailable
	}
	if _, err := s.pool.Exec(ctx, `SELECT operation_id, phase, session_ciphertext, retired_operation_id, retired_authority_scope
		FROM switchyard_identity.local_password_resets WHERE false`); err != nil {
		return ErrUnavailable
	}
	if _, err := s.pool.Exec(ctx, `SELECT cookie_proof, cookie_authority_scope
		FROM switchyard_identity.local_session_admissions WHERE false`); err != nil {
		return ErrUnavailable
	}
	if _, err := s.pool.Exec(ctx, `INSERT INTO switchyard_identity.session_realm (singleton, namespace)
		VALUES (true, $1) ON CONFLICT DO NOTHING`, s.namespace); err != nil {
		return ErrUnavailable
	}
	if err := s.checkRealm(ctx, s.pool); err != nil {
		return err
	}
	// Conservatively adopt unscoped pre-migration reservations as current.
	// Only a later, independently restored authority can retire that scope.
	if _, err := s.pool.Exec(ctx, `UPDATE switchyard_identity.local_accounts SET pending_password_scope = $1
		WHERE pending_password_flow IS NOT NULL AND pending_password_reset IS NULL AND pending_password_scope IS NULL`, s.scope); err != nil {
		return ErrUnavailable
	}
	return nil
}

type localSessionQuery interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func (s *LocalSessions) checkRealm(ctx context.Context, q localSessionQuery) error {
	var namespace string
	if err := q.QueryRow(ctx, `SELECT namespace FROM switchyard_identity.session_realm WHERE singleton`).Scan(&namespace); err != nil ||
		namespace != s.namespace {
		return ErrUnavailable
	}
	return nil
}

func (s *LocalSessions) LoginVersion(ctx context.Context, username string) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	var version int64
	err := s.pool.QueryRow(ctx, `SELECT CASE WHEN account.disabled IS TRUE OR account.pending_password_flow IS NOT NULL OR account.pending_password_reset IS NOT NULL
		THEN 0 ELSE COALESCE(account.credential_version, 1) END
		FROM switchyard_identity.session_realm realm
		LEFT JOIN switchyard_identity.local_accounts account ON account.username = $1
		WHERE realm.namespace = $2`, username, s.namespace).Scan(&version)
	if err != nil {
		return 0, ErrUnavailable
	}
	return version, nil
}

func (s *LocalSessions) Register(ctx context.Context, session oryauth.SessionRef, version int64, proof oryauth.CookieProof) error {
	if proof == (oryauth.CookieProof{}) {
		return ErrInvalid
	}
	admission, err := s.admissionID(session)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return ErrUnavailable
	}
	defer rollback(tx)
	if err := s.checkRealm(ctx, tx); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO switchyard_identity.local_accounts (identity_id, username)
		VALUES ($1, $2) ON CONFLICT (identity_id) DO NOTHING`, session.IdentityID, session.Account); err != nil {
		return ErrUnavailable
	}
	var (
		username pgtype.Text
		current  int64
		disabled bool
		pending  bool
	)
	if err := tx.QueryRow(ctx, `SELECT username, credential_version, disabled, pending_password_flow IS NOT NULL OR pending_password_reset IS NOT NULL
		FROM switchyard_identity.local_accounts WHERE identity_id = $1 FOR UPDATE`, session.IdentityID).
		Scan(&username, &current, &disabled, &pending); err != nil {
		return ErrUnavailable
	}
	if disabled || pending || !username.Valid || username.String != session.Account || version <= 0 || version != current {
		return oryauth.ErrInactive
	}
	if _, err := tx.Exec(ctx, `DELETE FROM switchyard_identity.local_session_admissions
		WHERE identity_id = $1 AND expires_at <= clock_timestamp()`, session.IdentityID); err != nil {
		return ErrUnavailable
	}
	command, err := tx.Exec(ctx, `INSERT INTO switchyard_identity.local_session_admissions
		(session_id, identity_id, credential_version, expires_at, cookie_proof, cookie_authority_scope)
		SELECT $1, $2, $3, $4::timestamptz, $5, $6 WHERE $4 > clock_timestamp()
		ON CONFLICT (session_id) DO NOTHING`, admission, session.IdentityID, version, session.ExpiresAt, proof[:], s.scope)
	if err != nil {
		return ErrUnavailable
	}
	if command.RowsAffected() != 1 {
		return oryauth.ErrInactive
	}
	return commit(ctx, tx)
}

// CookieInactive confirms a durable revocation or credential version change
// for a known cookie in this authority. The proof expires with its admission.
func (s *LocalSessions) CookieInactive(ctx context.Context, proof oryauth.CookieProof) (bool, error) {
	if proof == (oryauth.CookieProof{}) {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	var inactive bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM switchyard_identity.local_session_admissions admission
		JOIN switchyard_identity.local_accounts account USING (identity_id)
		WHERE admission.cookie_authority_scope = $1 AND admission.cookie_proof = $2
		  AND admission.expires_at > clock_timestamp()
		  AND (admission.revoked OR account.credential_version > admission.credential_version)
	) FROM switchyard_identity.session_realm WHERE namespace = $3`, s.scope, proof[:], s.namespace).Scan(&inactive)
	if err != nil {
		return false, ErrUnavailable
	}
	return inactive, nil
}

// Hold orders a protected request before any concurrent account disable or
// session revocation. The caller releases the read locks after the request.
func (s *LocalSessions) Hold(ctx context.Context, session oryauth.SessionRef) (func(), error) {
	admission, err := s.admissionID(session)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, ErrUnavailable
	}
	release := func() { rollback(tx) }
	if err := s.checkRealm(ctx, tx); err != nil {
		release()
		return nil, err
	}
	var version int64
	err = tx.QueryRow(ctx, `SELECT account.credential_version FROM switchyard_identity.local_accounts account
		JOIN switchyard_identity.local_session_admissions admission USING (identity_id, credential_version)
		WHERE account.identity_id = $1 AND account.username = $2 AND admission.session_id = $3
		  AND NOT account.disabled AND account.pending_password_flow IS NULL AND account.pending_password_reset IS NULL
		  AND NOT admission.revoked AND admission.expires_at > clock_timestamp()
		FOR SHARE OF account, admission`, session.IdentityID, session.Account, admission).Scan(&version)
	if err != nil {
		release()
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, oryauth.ErrInactive
		}
		return nil, ErrUnavailable
	}
	return release, nil
}

func (s *LocalSessions) Revoke(ctx context.Context, session oryauth.SessionRef) error {
	admission, err := s.admissionID(session)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return ErrUnavailable
	}
	defer rollback(tx)
	if err := s.checkRealm(ctx, tx); err != nil {
		return err
	}
	var requiredForRecovery bool
	if err := tx.QueryRow(ctx, `SELECT COALESCE(pending_password_session = $3::uuid, false)
		FROM switchyard_identity.local_accounts WHERE identity_id = $1 AND username = $2 FOR SHARE`,
		session.IdentityID, session.Account, admission).Scan(&requiredForRecovery); err != nil || requiredForRecovery {
		return ErrUnavailable
	}
	command, err := tx.Exec(ctx, `UPDATE switchyard_identity.local_session_admissions SET revoked = true
		WHERE identity_id = $1 AND session_id = $2`, session.IdentityID, admission)
	if err != nil || command.RowsAffected() != 1 {
		return ErrUnavailable
	}
	return commit(ctx, tx)
}

// Disable blocks an enrolled account or the sealed bootstrap identity before
// its first login. Repetition leaves the same credential version in place.
func (s *LocalSessions) Disable(ctx context.Context, identity string) error {
	id, err := uuid.Parse(identity)
	if err != nil || id == uuid.Nil || id.String() != identity {
		return ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return ErrUnavailable
	}
	defer rollback(tx)
	var changed bool
	err = tx.QueryRow(ctx, `INSERT INTO switchyard_identity.local_accounts AS account (identity_id, disabled)
		SELECT $1::uuid, true FROM switchyard_identity.session_realm
		WHERE namespace = $2 AND (
		  EXISTS (SELECT 1 FROM switchyard_identity.bootstrap WHERE sealed AND identity_id = $1)
		  OR EXISTS (SELECT 1 FROM switchyard_identity.local_accounts WHERE identity_id = $1)
		)
		ON CONFLICT (identity_id) DO UPDATE SET disabled = true, pending_password_flow = NULL, pending_password_session = NULL,
		  pending_password_reset = NULL, pending_password_scope = NULL,
		  credential_version = account.credential_version + CASE WHEN account.disabled THEN 0 ELSE 1 END
		RETURNING disabled`, id, s.namespace).Scan(&changed)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrInvalid
	}
	if err != nil || !changed {
		return ErrUnavailable
	}
	if _, err := tx.Exec(ctx, `UPDATE switchyard_identity.local_password_resets SET phase = 'cancelled', session_ciphertext = NULL
		WHERE identity_id = $1 AND phase IN ('reserved', 'applying', 'applied', 'rejected')`, id); err != nil {
		return ErrUnavailable
	}
	return commit(ctx, tx)
}
