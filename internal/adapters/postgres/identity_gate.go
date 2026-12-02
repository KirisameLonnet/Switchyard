package postgres

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	identityOperationLock    int64 = 0x535759445f49444e
	accessAdministrationLock int64 = 0x535759445f41444d
)

// HoldIdentityOperation orders one product identity operation before the
// exclusive maintenance barrier. Callers verify the writer after admission.
func HoldIdentityOperation(ctx context.Context, pool *pgxpool.Pool) (func(), error) {
	tx, err := lockIdentity(ctx, pool, "SELECT pg_advisory_xact_lock_shared($1::bigint)")
	if err != nil {
		return nil, err
	}
	return func() { rollback(tx) }, nil
}

// HoldAccessAdministration serializes grant publication with operations that
// can close a tenant's last local administrator. It holds the same shared
// maintenance admission as other identity writes.
func HoldAccessAdministration(ctx context.Context, pool *pgxpool.Pool) (func(), error) {
	tx, err := lockIdentity(ctx, pool, "SELECT pg_advisory_xact_lock_shared($1::bigint)")
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1::bigint)", accessAdministrationLock); err != nil {
		rollback(tx)
		return nil, ErrUnavailable
	}
	return func() { rollback(tx) }, nil
}

// WaitIdentityQuiesced drains admitted operations after the independent
// authority has been closed. It also checks the selected identity realm.
func WaitIdentityQuiesced(ctx context.Context, pool *pgxpool.Pool, namespace string) error {
	tx, err := lockIdentity(ctx, pool, "SELECT pg_advisory_xact_lock($1::bigint)")
	if err != nil {
		return err
	}
	defer rollback(tx)
	var realm string
	if err := tx.QueryRow(ctx, `SELECT namespace FROM switchyard_identity.session_realm
		WHERE singleton AND EXISTS (SELECT 1 FROM switchyard_identity.bootstrap WHERE sealed)`).Scan(&realm); err != nil ||
		realm != namespace || namespace == "" {
		return ErrUnavailable
	}
	return nil
}

func lockIdentity(ctx context.Context, pool *pgxpool.Pool, query string) (pgx.Tx, error) {
	if ctx == nil || pool == nil {
		return nil, ErrUnavailable
	}
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, ErrUnavailable
	}
	if _, err := tx.Exec(ctx, "SET LOCAL idle_in_transaction_session_timeout = 0"); err != nil {
		rollback(tx)
		return nil, ErrUnavailable
	}
	if _, err := tx.Exec(ctx, query, identityOperationLock); err != nil {
		rollback(tx)
		return nil, ErrUnavailable
	}
	return tx, nil
}
