package postgres

import (
	"context"
	"crypto/hmac"
	"errors"
	"math"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"switchyard/internal/auth/grantadmin"
)

const localAccountPageSize = 50

type ManagedLocalAccount struct {
	IdentityID        uuid.UUID
	Username          string
	State             string
	CredentialVersion uint64
}

const managedLocalAccountFields = `identity_id, username, disabled, credential_version,
	pending_password_flow IS NOT NULL OR pending_password_reset IS NOT NULL`

var (
	ErrLocalAccountNotFound = errors.New("local account not found")
	ErrLocalAccountConflict = errors.New("local account changed or an operation is already in progress")
)

func scanManagedLocalAccount(row interface{ Scan(...any) error }) (ManagedLocalAccount, error) {
	var account ManagedLocalAccount
	var disabled, pending bool
	var version int64
	err := row.Scan(&account.IdentityID, &account.Username, &disabled, &version, &pending)
	if errors.Is(err, pgx.ErrNoRows) {
		return account, ErrLocalAccountNotFound
	}
	if err != nil || account.IdentityID == uuid.Nil || account.Username == "" || version <= 0 {
		return account, ErrUnavailable
	}
	account.CredentialVersion = uint64(version)
	account.State = grantadmin.MemberAccountActive
	if disabled {
		account.State = grantadmin.MemberAccountDisabled
	} else if pending {
		account.State = grantadmin.MemberAccountPending
	}
	return account, nil
}

func (s *LocalSessions) ListManagedLocalAccounts(ctx context.Context, after string) ([]ManagedLocalAccount, string, error) {
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	rows, err := s.pool.Query(ctx, `SELECT `+managedLocalAccountFields+`
		FROM switchyard_identity.local_accounts WHERE username COLLATE "C" > $1 COLLATE "C"
		ORDER BY username COLLATE "C" LIMIT $2`, after, localAccountPageSize+1)
	if err != nil {
		return nil, "", ErrUnavailable
	}
	defer rows.Close()
	accounts := make([]ManagedLocalAccount, 0, localAccountPageSize)
	for rows.Next() {
		account, err := scanManagedLocalAccount(rows)
		if err != nil {
			return nil, "", err
		}
		accounts = append(accounts, account)
	}
	if rows.Err() != nil {
		return nil, "", ErrUnavailable
	}
	if len(accounts) > localAccountPageSize {
		return accounts[:localAccountPageSize], accounts[localAccountPageSize-1].Username, nil
	}
	return accounts, "", nil
}

func (s *LocalSessions) ManagedLocalAccount(ctx context.Context, username string) (ManagedLocalAccount, error) {
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	return scanManagedLocalAccount(s.pool.QueryRow(ctx, `SELECT `+managedLocalAccountFields+`
		FROM switchyard_identity.local_accounts WHERE username = $1`, username))
}

func (s *LocalSessions) ReserveManagedLocalAccount(ctx context.Context, operation uuid.UUID, username string, proof []byte) error {
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	result, err := s.pool.Exec(ctx, `INSERT INTO switchyard_identity.local_account_creation_operations
		(operation_id, username, request_proof) VALUES ($1, $2, $3) ON CONFLICT (operation_id) DO NOTHING`, operation, username, proof)
	if err != nil {
		return ErrUnavailable
	}
	if result.RowsAffected() == 1 {
		return nil
	}
	var recordedUsername string
	var recordedProof []byte
	if err := s.pool.QueryRow(ctx, `SELECT username, request_proof FROM switchyard_identity.local_account_creation_operations
		WHERE operation_id = $1`, operation).Scan(&recordedUsername, &recordedProof); err != nil {
		return ErrUnavailable
	}
	defer clear(recordedProof)
	if recordedUsername != username || !hmac.Equal(recordedProof, proof) {
		return ErrLocalAccountConflict
	}
	return nil
}

func (s *LocalSessions) RecordManagedLocalAccount(ctx context.Context, identity uuid.UUID, username string) (ManagedLocalAccount, error) {
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	if _, err := s.pool.Exec(ctx, `INSERT INTO switchyard_identity.local_accounts (identity_id, username)
		VALUES ($1, $2) ON CONFLICT DO NOTHING`, identity, username); err != nil {
		return ManagedLocalAccount{}, ErrUnavailable
	}
	account, err := s.ManagedLocalAccount(ctx, username)
	if err == nil && account.IdentityID != identity {
		return ManagedLocalAccount{}, ErrLocalAccountConflict
	}
	return account, err
}

func (s *LocalSessions) ReadManagedAccessOperation(ctx context.Context, operation uuid.UUID, account ManagedLocalAccount, expected uint64, enabled bool) (ManagedLocalAccount, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	return readManagedAccessOperation(ctx, s.pool, operation, account, expected, enabled)
}

func readManagedAccessOperation(ctx context.Context, query localSessionQuery, operation uuid.UUID, account ManagedLocalAccount, expected uint64, enabled bool) (ManagedLocalAccount, bool, error) {
	var identity uuid.UUID
	var recordedEnabled bool
	var before, version int64
	err := query.QueryRow(ctx, `SELECT identity_id, enabled, previous_credential_version, credential_version
		FROM switchyard_identity.local_account_access_operations WHERE operation_id = $1`, operation).
		Scan(&identity, &recordedEnabled, &before, &version)
	if errors.Is(err, pgx.ErrNoRows) {
		return ManagedLocalAccount{}, false, nil
	}
	if err != nil || before <= 0 || version < before {
		return ManagedLocalAccount{}, false, ErrUnavailable
	}
	if identity != account.IdentityID || recordedEnabled != enabled || uint64(before) != expected {
		return ManagedLocalAccount{}, true, ErrLocalAccountConflict
	}
	account.CredentialVersion = uint64(version)
	account.State = grantadmin.MemberAccountDisabled
	if enabled {
		account.State = grantadmin.MemberAccountActive
	}
	return account, true, nil
}

// SetManagedLocalAccountEnabled advances the admission generation on each
// state change; enabling an account never revives its previous sessions.
func (s *LocalSessions) SetManagedLocalAccountEnabled(ctx context.Context, operation uuid.UUID, username string, expected uint64, enabled bool) (ManagedLocalAccount, error) {
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return ManagedLocalAccount{}, ErrUnavailable
	}
	defer rollback(tx)
	account, err := scanManagedLocalAccount(tx.QueryRow(ctx, `SELECT `+managedLocalAccountFields+`
		FROM switchyard_identity.local_accounts WHERE username = $1 FOR UPDATE`, username))
	if err != nil {
		return account, err
	}
	if completed, found, err := readManagedAccessOperation(ctx, tx, operation, account, expected, enabled); found || err != nil {
		return completed, err
	}
	if account.CredentialVersion != expected || expected >= math.MaxInt64 || account.State == grantadmin.MemberAccountPending {
		return ManagedLocalAccount{}, ErrLocalAccountConflict
	}
	wasEnabled := account.State == grantadmin.MemberAccountActive
	if wasEnabled != enabled {
		account.CredentialVersion++
		_, err := tx.Exec(ctx, `UPDATE switchyard_identity.local_accounts SET disabled = $2, credential_version = $3
			WHERE identity_id = $1`, account.IdentityID, !enabled, int64(account.CredentialVersion))
		if err != nil {
			return ManagedLocalAccount{}, ErrUnavailable
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO switchyard_identity.local_account_access_operations
		(operation_id, identity_id, enabled, previous_credential_version, credential_version) VALUES ($1, $2, $3, $4, $5)`,
		operation, account.IdentityID, enabled, int64(expected), int64(account.CredentialVersion)); err != nil || tx.Commit(ctx) != nil {
		return ManagedLocalAccount{}, ErrUnavailable
	}
	account.State = grantadmin.MemberAccountDisabled
	if enabled {
		account.State = grantadmin.MemberAccountActive
	}
	return account, nil
}
