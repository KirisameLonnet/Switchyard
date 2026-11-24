package postgres

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"switchyard/internal/auth/grantadmin"
	"switchyard/internal/domain"
)

type GrantLedger struct {
	pool *pgxpool.Pool
}

var _ grantadmin.Ledger = (*GrantLedger)(nil)

func NewGrantLedger(pool *pgxpool.Pool) (*GrantLedger, error) {
	if pool == nil {
		return nil, grantadmin.ErrInvalid
	}
	return &GrantLedger{pool: pool}, nil
}

type grantTenant struct {
	epoch      string
	generation uint64
	snapshot   domain.AuthSnapshot
	pending    *string
}

func lockGrantTenant(ctx context.Context, tx pgx.Tx, tenant string) (grantTenant, error) {
	var row grantTenant
	var encoded []byte
	var revision, generation int64
	err := tx.QueryRow(ctx, `SELECT authority_epoch, generation, auth_revision, snapshot, pending_operation
		FROM switchyard_identity.authorization_tenants WHERE tenant_id = $1 FOR UPDATE`, tenant).
		Scan(&row.epoch, &generation, &revision, &encoded, &row.pending)
	if err != nil || generation < 0 || revision < 0 || json.Unmarshal(encoded, &row.snapshot) != nil ||
		row.snapshot.PGRevision != uint64(revision) {
		return grantTenant{}, grantadmin.ErrUnknown
	}
	row.generation = uint64(generation)
	return row, nil
}

func readGrantPlan(ctx context.Context, tx pgx.Tx, tenant, op string) (grantadmin.Prepared, string, error) {
	var prepared grantadmin.Prepared
	var encoded []byte
	var revision int64
	var phase string
	err := tx.QueryRow(ctx, `SELECT plan, preparation_revision, phase FROM switchyard_identity.authorization_operations
		WHERE tenant_id = $1 AND operation_id = $2`, tenant, op).Scan(&encoded, &revision, &phase)
	if errors.Is(err, pgx.ErrNoRows) {
		return prepared, "", nil
	}
	if err != nil || revision <= 0 || json.Unmarshal(encoded, &prepared.Plan) != nil {
		return grantadmin.Prepared{}, "", grantadmin.ErrUnknown
	}
	prepared.Preparation = uint64(revision)
	prepared.Complete = phase == "complete"
	if prepared.Validate() != nil || prepared.TenantID != tenant || prepared.OperationID != op {
		return grantadmin.Prepared{}, "", grantadmin.ErrUnknown
	}
	return prepared, phase, nil
}

func (l *GrantLedger) Prepare(ctx context.Context, change grantadmin.Change, epoch string) (grantadmin.Prepared, error) {
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	tx, err := l.pool.Begin(ctx)
	if err != nil {
		return grantadmin.Prepared{}, grantadmin.ErrUnknown
	}
	defer rollback(tx)
	if change.ExpectedRevision == 0 {
		_, err := tx.Exec(ctx, `INSERT INTO switchyard_identity.authorization_tenants
			(tenant_id, authority_epoch, generation, auth_revision, snapshot)
			VALUES ($1,$2,0,0,'{}') ON CONFLICT (tenant_id) DO NOTHING`, change.TenantID, epoch)
		if err != nil {
			return grantadmin.Prepared{}, grantadmin.ErrUnknown
		}
	}
	row, err := lockGrantTenant(ctx, tx, change.TenantID)
	if err != nil || row.epoch != epoch {
		return grantadmin.Prepared{}, grantadmin.ErrUnknown
	}
	before, phase, err := readGrantPlan(ctx, tx, change.TenantID, change.OperationID)
	if err != nil {
		return grantadmin.Prepared{}, err
	}
	if phase != "" {
		if !before.Matches(change, epoch) || !before.Complete && (row.pending == nil || *row.pending != before.OperationID) {
			return grantadmin.Prepared{}, grantadmin.ErrConflict
		}
		return before, nil
	}
	if row.pending != nil || change.ExpectedRevision != row.snapshot.PGRevision {
		return grantadmin.Prepared{}, grantadmin.ErrConflict
	}
	plan, err := grantadmin.MakePlan(change, epoch, row.generation, row.snapshot)
	if err != nil {
		return grantadmin.Prepared{}, err
	}
	data, err := json.Marshal(plan)
	if err != nil {
		return grantadmin.Prepared{}, grantadmin.ErrInvalid
	}
	var sequence int64
	err = tx.QueryRow(ctx, `INSERT INTO switchyard_identity.authorization_operations (tenant_id, operation_id, plan, phase)
		VALUES ($1,$2,$3,'prepared') RETURNING preparation_revision`, change.TenantID, change.OperationID, data).Scan(&sequence)
	if err != nil || sequence <= 0 {
		return grantadmin.Prepared{}, grantadmin.ErrUnknown
	}
	result, err := tx.Exec(ctx, `UPDATE switchyard_identity.authorization_tenants SET pending_operation = $2 WHERE tenant_id = $1`,
		change.TenantID, change.OperationID)
	if err != nil || result.RowsAffected() != 1 || tx.Commit(ctx) != nil {
		return grantadmin.Prepared{}, grantadmin.ErrUnknown
	}
	return grantadmin.Prepared{Plan: plan, Preparation: uint64(sequence)}, nil
}

func (l *GrantLedger) Apply(ctx context.Context, prepared grantadmin.Prepared) (domain.AuthSnapshot, error) {
	return l.advance(ctx, prepared, false)
}

func (l *GrantLedger) Complete(ctx context.Context, prepared grantadmin.Prepared) error {
	_, err := l.advance(ctx, prepared, true)
	return err
}

func (l *GrantLedger) advance(ctx context.Context, prepared grantadmin.Prepared, complete bool) (domain.AuthSnapshot, error) {
	var empty domain.AuthSnapshot
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	tx, err := l.pool.Begin(ctx)
	if err != nil {
		return empty, grantadmin.ErrUnknown
	}
	defer rollback(tx)
	row, err := lockGrantTenant(ctx, tx, prepared.TenantID)
	if err != nil || row.epoch != prepared.Epoch {
		return empty, grantadmin.ErrUnknown
	}
	current, phase, err := readGrantPlan(ctx, tx, prepared.TenantID, prepared.OperationID)
	if err != nil || phase == "" || current.ChangeOperation() != prepared.ChangeOperation() || current.After != prepared.After {
		return empty, grantadmin.ErrUnknown
	}
	if current.Complete && complete {
		return current.After, nil
	}
	if row.pending == nil || *row.pending != current.OperationID {
		return empty, grantadmin.ErrUnknown
	}
	if phase == "applied" && row.snapshot == current.After && row.generation == current.BaseGeneration+1 {
		if !complete {
			return current.After, nil
		}
	} else if phase != "prepared" || complete || row.snapshot != current.Before || row.generation != current.BaseGeneration {
		return empty, grantadmin.ErrUnknown
	}

	var result pgconn.CommandTag
	next := "applied"
	if complete {
		next = "complete"
		result, err = tx.Exec(ctx, `UPDATE switchyard_identity.authorization_tenants SET pending_operation = NULL WHERE tenant_id = $1`, current.TenantID)
	} else {
		data, marshalErr := json.Marshal(current.After)
		if marshalErr != nil {
			return empty, grantadmin.ErrUnknown
		}
		result, err = tx.Exec(ctx, `UPDATE switchyard_identity.authorization_tenants SET generation = $2, auth_revision = $3, snapshot = $4
			WHERE tenant_id = $1`, current.TenantID, int64(current.BaseGeneration+1), int64(current.After.PGRevision), data)
	}
	if err != nil || result.RowsAffected() != 1 {
		return empty, grantadmin.ErrUnknown
	}
	result, err = tx.Exec(ctx, `UPDATE switchyard_identity.authorization_operations SET phase = $3
		WHERE tenant_id = $1 AND operation_id = $2`, current.TenantID, current.OperationID, next)
	if err != nil || result.RowsAffected() != 1 || tx.Commit(ctx) != nil {
		return empty, grantadmin.ErrUnknown
	}
	return current.After, nil
}
