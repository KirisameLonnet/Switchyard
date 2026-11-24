package postgres

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"switchyard/internal/auth/oryauth"
)

type LocalSessions struct {
	pool      *pgxpool.Pool
	namespace string
}

var _ oryauth.SessionLedger = (*LocalSessions)(nil)

func NewLocalSessions(pool *pgxpool.Pool, namespace string) (*LocalSessions, error) {
	if pool == nil || len(namespace) == 0 || len(namespace) > 256 {
		return nil, ErrInvalid
	}
	return &LocalSessions{pool: pool, namespace: namespace}, nil
}

// Ready fixes the identity realm across replicas. A mismatched configuration
// cannot claim the database even if no session has been admitted yet.
func (s *LocalSessions) Ready(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	if _, err := s.pool.Exec(ctx, `INSERT INTO switchyard_identity.session_realm (singleton, namespace)
		VALUES (true, $1) ON CONFLICT DO NOTHING`, s.namespace); err != nil {
		return ErrUnavailable
	}
	return s.checkRealm(ctx, s.pool)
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
	err := s.pool.QueryRow(ctx, `SELECT CASE WHEN account.disabled IS TRUE THEN 0 ELSE COALESCE(account.credential_version, 1) END
		FROM switchyard_identity.session_realm realm
		LEFT JOIN switchyard_identity.local_accounts account ON account.username = $1
		WHERE realm.namespace = $2`, username, s.namespace).Scan(&version)
	if err != nil {
		return 0, ErrUnavailable
	}
	return version, nil
}

func (s *LocalSessions) Register(ctx context.Context, session oryauth.SessionRef, version int64) error {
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
	)
	if err := tx.QueryRow(ctx, `SELECT username, credential_version, disabled FROM switchyard_identity.local_accounts
		WHERE identity_id = $1 FOR UPDATE`, session.IdentityID).Scan(&username, &current, &disabled); err != nil {
		return ErrUnavailable
	}
	if disabled || !username.Valid || username.String != session.Account || version <= 0 || version != current {
		return oryauth.ErrInactive
	}
	if _, err := tx.Exec(ctx, `DELETE FROM switchyard_identity.local_session_admissions
		WHERE identity_id = $1 AND expires_at <= clock_timestamp()`, session.IdentityID); err != nil {
		return ErrUnavailable
	}
	command, err := tx.Exec(ctx, `INSERT INTO switchyard_identity.local_session_admissions
		(session_id, identity_id, credential_version, expires_at)
		SELECT $1, $2, $3, $4::timestamptz WHERE $4 > clock_timestamp()
		ON CONFLICT (session_id) DO NOTHING`, session.ID, session.IdentityID, version, session.ExpiresAt)
	if err != nil {
		return ErrUnavailable
	}
	if command.RowsAffected() != 1 {
		return oryauth.ErrInactive
	}
	return commit(ctx, tx)
}

// Hold orders a protected request before any concurrent account disable or
// session revocation. The caller releases the read locks after the request.
func (s *LocalSessions) Hold(ctx context.Context, session oryauth.SessionRef) (func(), error) {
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
		  AND NOT account.disabled AND NOT admission.revoked AND admission.expires_at > clock_timestamp()
		FOR SHARE OF account, admission`, session.IdentityID, session.Account, session.ID).Scan(&version)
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
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	command, err := s.pool.Exec(ctx, `UPDATE switchyard_identity.local_session_admissions AS admission
		SET revoked = true
		FROM switchyard_identity.session_realm realm
		JOIN switchyard_identity.local_accounts account ON account.username = $2
		WHERE realm.namespace = $4 AND account.identity_id = $1 AND admission.session_id = $3
		  AND admission.identity_id = account.identity_id`, session.IdentityID, session.Account, session.ID, s.namespace)
	if err != nil || command.RowsAffected() != 1 {
		return ErrUnavailable
	}
	return nil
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
	var changed bool
	err = s.pool.QueryRow(ctx, `INSERT INTO switchyard_identity.local_accounts AS account (identity_id, disabled)
		SELECT $1::uuid, true FROM switchyard_identity.session_realm
		WHERE namespace = $2 AND (
		  EXISTS (SELECT 1 FROM switchyard_identity.bootstrap WHERE sealed AND identity_id = $1)
		  OR EXISTS (SELECT 1 FROM switchyard_identity.local_accounts WHERE identity_id = $1)
		)
		ON CONFLICT (identity_id) DO UPDATE SET disabled = true,
		  credential_version = account.credential_version + CASE WHEN account.disabled THEN 0 ELSE 1 END
		RETURNING disabled`, id, s.namespace).Scan(&changed)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrInvalid
	}
	if err != nil || !changed {
		return ErrUnavailable
	}
	return nil
}
