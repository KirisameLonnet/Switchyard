package postgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"switchyard/internal/auth/localreset"
)

var _ localreset.Ledger = (*LocalSessions)(nil)

// HoldPasswordReset serializes native workflows without holding the account
// row across network I/O. The durable phase and version fence every write.
func (s *LocalSessions) HoldPasswordReset(ctx context.Context, identity uuid.UUID) (func(), error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, ErrUnavailable
	}
	release := func() { rollback(tx) }
	if _, err := tx.Exec(ctx, "SET LOCAL idle_in_transaction_session_timeout = 0"); err != nil {
		release()
		return nil, ErrUnavailable
	}
	digest := sha256.Sum256(identity[:])
	var locked bool
	err = tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock($1::int, $2::int)",
		int32(binary.BigEndian.Uint32(digest[:4])), int32(binary.BigEndian.Uint32(digest[4:8]))).Scan(&locked)
	if err != nil {
		release()
		return nil, ErrUnavailable
	}
	if !locked {
		release()
		return nil, localreset.ErrConflict
	}
	return release, nil
}

func (s *LocalSessions) ReservePasswordReset(ctx context.Context, request localreset.Request) (localreset.Record, error) {
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	var record localreset.Record
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return record, ErrUnavailable
	}
	defer rollback(tx)
	if err := s.checkRealm(ctx, tx); err != nil {
		return record, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO switchyard_identity.local_accounts (identity_id, username)
		VALUES ($1, $2) ON CONFLICT DO NOTHING`, request.Identity, request.Account); err != nil {
		return record, ErrUnavailable
	}
	var username pgtype.Text
	var pending, pendingFlow, pendingFlowScope pgtype.UUID
	var disabled bool
	var version int64
	err = tx.QueryRow(ctx, `SELECT username, disabled, pending_password_flow, pending_password_scope, pending_password_reset, credential_version
		FROM switchyard_identity.local_accounts WHERE identity_id = $1 FOR UPDATE`, request.Identity).
		Scan(&username, &disabled, &pendingFlow, &pendingFlowScope, &pending, &version)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && (!username.Valid || username.String != request.Account) {
		return record, localreset.ErrConflict
	}
	if err != nil {
		return record, ErrUnavailable
	}
	var identity, scope uuid.UUID
	var retired pgtype.UUID
	var previousVersion int64
	var proof []byte
	err = tx.QueryRow(ctx, `SELECT identity_id, authority_scope, credential_version, request_proof, phase, session_ciphertext, retired_operation_id
		FROM switchyard_identity.local_password_resets WHERE operation_id = $1`, request.Operation).
		Scan(&identity, &scope, &previousVersion, &proof, &record.Phase, &record.Secret, &retired)
	defer clear(proof)
	if err == nil {
		terminal := record.Phase == localreset.Complete || record.Phase == localreset.Failed
		if identity != request.Identity || scope != s.scope || retired.Bytes != request.Retired ||
			!hmac.Equal(proof, request.Proof) || record.Phase == localreset.Cancelled ||
			!terminal && (!pending.Valid || pending.Bytes != request.Operation || version != previousVersion || disabled) {
			return localreset.Record{}, localreset.ErrConflict
		}
		return record, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return record, ErrUnavailable
	}
	if disabled || version == 9223372036854775807 {
		return record, localreset.ErrConflict
	}
	var retiredScope pgtype.UUID
	if request.Retired == uuid.Nil {
		if pending.Valid || pendingFlow.Valid {
			return record, localreset.ErrConflict
		}
	} else {
		if s.legacy || !pendingFlow.Valid || pendingFlow.Bytes != request.Retired {
			return record, localreset.ErrConflict
		}
		retiredScope = pendingFlowScope
		if pending.Valid {
			err := tx.QueryRow(ctx, `UPDATE switchyard_identity.local_password_resets SET phase = 'cancelled', session_ciphertext = NULL
				WHERE operation_id = $1 AND identity_id = $2 AND authority_scope <> $3 AND credential_version = $4
				  AND phase IN ('reserved', 'applying', 'applied', 'rejected') RETURNING authority_scope`,
				request.Retired, request.Identity, s.scope, version).Scan(&retiredScope)
			if errors.Is(err, pgx.ErrNoRows) {
				return record, localreset.ErrConflict
			}
			if err != nil {
				return record, ErrUnavailable
			}
		}
		if !retiredScope.Valid || retiredScope.Bytes == s.scope {
			return record, localreset.ErrConflict
		}
		retired = pgtype.UUID{Bytes: request.Retired, Valid: true}
	}
	insert, err := tx.Exec(ctx, `INSERT INTO switchyard_identity.local_password_resets
		(operation_id, identity_id, authority_scope, credential_version, request_proof, phase, retired_operation_id, retired_authority_scope)
		VALUES ($1, $2, $3, $4, $5, 'reserved', $6, $7) ON CONFLICT (operation_id) DO NOTHING`,
		request.Operation, request.Identity, s.scope, version, request.Proof, retired, retiredScope)
	if err != nil {
		return record, ErrUnavailable
	}
	if insert.RowsAffected() != 1 {
		return record, localreset.ErrConflict
	}
	if _, err := tx.Exec(ctx, `UPDATE switchyard_identity.local_accounts
		SET pending_password_reset = $2, pending_password_flow = $2, pending_password_session = $2, pending_password_scope = NULL
		WHERE identity_id = $1`, request.Identity, request.Operation); err != nil {
		return record, ErrUnavailable
	}
	return localreset.Record{Phase: localreset.Reserved}, commit(ctx, tx)
}

func (s *LocalSessions) AdvancePasswordReset(ctx context.Context, request localreset.Request, from, to localreset.Phase, secret []byte) error {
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
	var version int64
	err = tx.QueryRow(ctx, `SELECT credential_version FROM switchyard_identity.local_accounts
		WHERE identity_id = $1 AND username = $2 AND pending_password_reset = $3 AND NOT disabled
		FOR UPDATE`, request.Identity, request.Account, request.Operation).Scan(&version)
	if errors.Is(err, pgx.ErrNoRows) {
		return localreset.ErrConflict
	}
	if err != nil {
		return ErrUnavailable
	}
	updated, err := tx.Exec(ctx, `UPDATE switchyard_identity.local_password_resets SET phase = $4, session_ciphertext = $5
		WHERE operation_id = $1 AND identity_id = $2 AND phase = $3 AND authority_scope = $6
		  AND credential_version = $7 AND request_proof = $8`, request.Operation, request.Identity, from, to, secret, s.scope, version, request.Proof)
	if err != nil {
		return ErrUnavailable
	}
	if updated.RowsAffected() != 1 {
		return localreset.ErrConflict
	}
	if to == localreset.Complete || to == localreset.Failed {
		if _, err := tx.Exec(ctx, `UPDATE switchyard_identity.local_accounts SET
			credential_version = credential_version + 1, pending_password_reset = NULL,
			pending_password_flow = NULL, pending_password_session = NULL
			WHERE identity_id = $1`, request.Identity); err != nil {
			return ErrUnavailable
		}
	}
	return commit(ctx, tx)
}
