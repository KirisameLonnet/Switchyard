package postgres

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// leadershipTransferLock serializes raft leadership transfers across control
// plane replicas. It is distinct from the identity admission locks so a slow
// or pending transfer never blocks an identity operation.
const leadershipTransferLock int64 = 0x535759445f4c4452

// TryHoldLeadershipTransfer takes a non-blocking cross-replica lease. held is
// false when another replica already holds it; that replica runs the cycle.
func TryHoldLeadershipTransfer(ctx context.Context, pool *pgxpool.Pool) (release func(), held bool, err error) {
	if ctx == nil || pool == nil || ctx.Err() != nil {
		return nil, false, ErrUnavailable
	}
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, false, ErrUnavailable
	}
	// A transfer cycle can wait on a slow remote member. Keep the lease
	// transaction from being cancelled by the idle-in-transaction timeout.
	if _, err := tx.Exec(ctx, "SET LOCAL idle_in_transaction_session_timeout = 0"); err != nil {
		rollback(tx)
		return nil, false, ErrUnavailable
	}
	if err := tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock($1::bigint)", leadershipTransferLock).Scan(&held); err != nil {
		rollback(tx)
		return nil, false, ErrUnavailable
	}
	if !held {
		rollback(tx)
		return nil, false, nil
	}
	return func() { rollback(tx) }, true, nil
}
