package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

	"switchyard/internal/auth/oryauth"
)

// BeginPasswordChange commits a closed account boundary before a single
// credential mutation may be sent to Kratos. The pending state survives
// process loss and prevents new sessions and authenticated requests.
func (s *LocalSessions) BeginPasswordChange(ctx context.Context, session oryauth.SessionRef, flow string) error {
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
	// Check the account under a write lock before reading the admission.
	// The separate SELECT then sees any logout that committed while waiting.
	var version int64
	err = tx.QueryRow(ctx, `SELECT credential_version FROM switchyard_identity.local_accounts
		WHERE identity_id = $1 AND username = $2 AND NOT disabled AND pending_password_flow IS NULL AND pending_password_reset IS NULL
		  AND completed_password_flow IS DISTINCT FROM $3::uuid AND credential_version < 9223372036854775807
		FOR UPDATE`, session.IdentityID, session.Account, flow).Scan(&version)
	if errors.Is(err, pgx.ErrNoRows) {
		return oryauth.ErrInactive
	}
	if err != nil {
		return ErrUnavailable
	}
	var admitted bool
	err = tx.QueryRow(ctx, `SELECT true FROM switchyard_identity.local_session_admissions
		WHERE session_id = $1 AND identity_id = $2 AND credential_version = $3
		  AND NOT revoked AND expires_at > clock_timestamp() FOR SHARE`,
		admission, session.IdentityID, version).Scan(&admitted)
	if errors.Is(err, pgx.ErrNoRows) {
		return oryauth.ErrInactive
	}
	if err != nil || !admitted {
		return ErrUnavailable
	}
	if _, err := tx.Exec(ctx, `UPDATE switchyard_identity.local_accounts
		SET pending_password_flow = $2, pending_password_session = $3, pending_password_scope = $4 WHERE identity_id = $1`,
		session.IdentityID, flow, admission, s.scope); err != nil {
		return ErrUnavailable
	}
	return commit(ctx, tx)
}

// FinishPasswordChange accepts only the reserved operation. Successful
// completion increments the version once. A proven provider rejection opens
// the account at the original version. Unknown outcomes remain pending.
func (s *LocalSessions) FinishPasswordChange(ctx context.Context, session oryauth.SessionRef, flow string, applied bool) error {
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
	command, err := tx.Exec(ctx, `UPDATE switchyard_identity.local_accounts AS account
		SET credential_version = account.credential_version + CASE WHEN $5 AND account.pending_password_flow IS NOT NULL THEN 1 ELSE 0 END,
		    completed_password_flow = CASE WHEN $5 THEN $4 ELSE account.completed_password_flow END,
		    completed_password_session = CASE WHEN $5 THEN $3 ELSE account.completed_password_session END,
		    pending_password_flow = NULL, pending_password_session = NULL, pending_password_scope = NULL
		FROM switchyard_identity.session_realm realm
		WHERE realm.namespace = $6 AND account.identity_id = $1 AND account.username = $2 AND NOT account.disabled
		  AND account.pending_password_reset IS NULL AND (
		  (account.pending_password_flow = $4 AND account.pending_password_session = $3 AND
		    (account.pending_password_scope IS NULL OR account.pending_password_scope = $7))
		  OR ($5 AND account.pending_password_flow IS NULL AND account.completed_password_flow = $4 AND account.completed_password_session = $3)
		)`, session.IdentityID, session.Account, admission, flow, applied, s.namespace, s.scope)
	if err != nil {
		return ErrUnavailable
	}
	if command.RowsAffected() != 1 {
		return oryauth.ErrInactive
	}
	return commit(ctx, tx)
}
