package postgres

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"switchyard/internal/auth/admininit"
)

type BootstrapLedger struct {
	pool *pgxpool.Pool
}

var _ admininit.Ledger = (*BootstrapLedger)(nil)

func NewBootstrapLedger(pool *pgxpool.Pool) *BootstrapLedger {
	return &BootstrapLedger{pool: pool}
}

func (l *BootstrapLedger) ReadBootstrap(ctx context.Context) (admininit.BootstrapState, error) {
	var state admininit.BootstrapState
	var operation uuid.UUID
	var identity *uuid.UUID
	var tag []byte
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	err := l.pool.QueryRow(ctx, `SELECT operation_id, request_tag, identity_id, sealed
		FROM switchyard_identity.bootstrap WHERE singleton = true`).Scan(&operation, &tag, &identity, &state.Sealed)
	if errors.Is(err, pgx.ErrNoRows) {
		return state, nil
	}
	if err != nil || operation == uuid.Nil {
		return admininit.BootstrapState{}, admininit.ErrUnavailable
	}
	state.OperationID = operation.String()
	if identity == nil {
		if state.Sealed || len(tag) != len(state.RequestTag) {
			return admininit.BootstrapState{}, admininit.ErrUnavailable
		}
		copy(state.RequestTag[:], tag)
		return state, nil
	}
	if *identity == uuid.Nil || tag != nil {
		return admininit.BootstrapState{}, admininit.ErrUnavailable
	}
	state.IdentityID = identity.String()
	return state, nil
}

func (l *BootstrapLedger) ReserveBootstrap(ctx context.Context, attempt admininit.BootstrapState) (admininit.BootstrapState, error) {
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	_, err := l.pool.Exec(ctx, `INSERT INTO switchyard_identity.bootstrap (singleton, operation_id, request_tag)
		VALUES (true, $1::uuid, $2) ON CONFLICT (singleton) DO NOTHING`, attempt.OperationID, attempt.RequestTag[:])
	if err != nil {
		return admininit.BootstrapState{}, admininit.ErrUnavailable
	}
	return l.ReadBootstrap(ctx)
}

func (l *BootstrapLedger) CompleteBootstrap(ctx context.Context, attempt admininit.BootstrapState, identity string) error {
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	result, err := l.pool.Exec(ctx, `UPDATE switchyard_identity.bootstrap SET identity_id = $3::uuid, request_tag = NULL
		WHERE singleton = true AND operation_id = $1::uuid AND identity_id IS NULL AND request_tag = $2`,
		attempt.OperationID, attempt.RequestTag[:], identity)
	if err != nil {
		return admininit.ErrUnavailable
	}
	if result.RowsAffected() == 1 {
		return nil
	}
	actual, err := l.ReadBootstrap(ctx)
	if err != nil || actual.OperationID != attempt.OperationID || actual.IdentityID != identity {
		return admininit.ErrUnavailable
	}
	return nil
}

func (l *BootstrapLedger) MarkBootstrapSealed(ctx context.Context, operation, identity string) error {
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	result, err := l.pool.Exec(ctx, `UPDATE switchyard_identity.bootstrap SET sealed = true
		WHERE singleton = true AND operation_id = $1::uuid AND identity_id = $2::uuid`, operation, identity)
	if err != nil || result.RowsAffected() != 1 {
		return admininit.ErrUnavailable
	}
	return nil
}
