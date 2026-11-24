package postgres

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"switchyard/internal/auth/grantadmin"
	"switchyard/internal/domain"
)

const originalGrantRows = `jsonb_to_recordset(current_setting('switchyard.recovery_grants')::jsonb)
	AS source(tenant_id text, authority_epoch text, generation bigint, next_generation bigint)`

const projectOriginalGrants = `SELECT (to_jsonb(t) ||
	CASE WHEN source.tenant_id IS NULL THEN '{}'::jsonb
	ELSE jsonb_build_object('authority_epoch', source.authority_epoch, 'generation', source.generation) END)::text AS document
	FROM switchyard_identity.authorization_tenants AS t LEFT JOIN ` + originalGrantRows + ` USING (tenant_id)`

type originalGrantRow struct {
	TenantID       string `json:"tenant_id"`
	Epoch          string `json:"authority_epoch"`
	Generation     uint64 `json:"generation"`
	NextGeneration uint64 `json:"next_generation"`
}

// StageRecoveredGrantLedger updates only epoch and generation. On retry, the
// known substitution reconstructs the original PostgreSQL digest from the
// current rows and verifies it against the same pre-migration evidence.
func StageRecoveredGrantLedger(ctx context.Context, product, kratos *pgxpool.Pool, original domain.IdentitySnapshot,
	origin domain.IdentityOrigin, nextEpoch string, bindings []grantadmin.RecoveryBinding, checkAuthority func(context.Context) error) error {
	return reconcileRecoveredGrantLedger(ctx, product, kratos, original, origin, nextEpoch, bindings, checkAuthority, false)
}

// VerifyStagedGrantLedger confirms the whole post-stage ledger and original
// identity pair without granting permission to update either database.
func VerifyStagedGrantLedger(ctx context.Context, product, kratos *pgxpool.Pool, original domain.IdentitySnapshot,
	origin domain.IdentityOrigin, nextEpoch string, bindings []grantadmin.RecoveryBinding, checkAuthority func(context.Context) error) error {
	return reconcileRecoveredGrantLedger(ctx, product, kratos, original, origin, nextEpoch, bindings, checkAuthority, true)
}

func reconcileRecoveredGrantLedger(ctx context.Context, product, kratos *pgxpool.Pool, original domain.IdentitySnapshot,
	origin domain.IdentityOrigin, nextEpoch string, bindings []grantadmin.RecoveryBinding, checkAuthority func(context.Context) error, verifyOnly bool) error {
	if checkAuthority == nil || product == nil || kratos == nil || origin.PrincipalBinding != original.PrincipalBinding ||
		nextEpoch == "" || len(bindings) > grantadmin.MaxRecoveryTenants {
		return grantadmin.ErrRecoveryGrants
	}
	barrier, err := lockIdentity(ctx, product, "SELECT pg_advisory_xact_lock($1::bigint)")
	if err != nil {
		return err
	}
	defer rollback(barrier)
	administrator, err := recoveryAdministrator(ctx, barrier, origin.PrincipalBinding)
	if err != nil {
		return err
	}
	native, err := scanIdentityDataset(ctx, kratos, origin.Kratos.Schema, administrator, nil)
	if err != nil {
		return err
	}
	expectedKratos := original.Kratos
	expectedKratos.ClusterID, expectedKratos.Database = origin.Kratos.ClusterID, origin.Kratos.Database
	if native != expectedKratos {
		return ErrIdentitySnapshot
	}
	options := pgx.TxOptions{IsoLevel: pgx.RepeatableRead}
	if verifyOnly {
		options.AccessMode = pgx.ReadOnly
	}
	tx, err := product.BeginTx(ctx, options)
	if err != nil {
		return ErrIdentitySnapshot
	}
	defer rollback(tx)
	input := make([]originalGrantRow, 0, len(bindings))
	for _, binding := range bindings {
		before := binding.PreviousFence
		input = append(input, originalGrantRow{TenantID: before.TenantID, Epoch: before.AuthorityEpoch,
			Generation: before.Generation, NextGeneration: binding.NextGeneration})
	}
	projection, err := json.Marshal(input)
	if err != nil {
		return ErrIdentitySnapshot
	}
	var needsStage bool
	snapshot, err := inspectIdentityDataset(ctx, tx, identitySchema, "", func(tx pgx.Tx) error {
		rows, err := readRecoveryGrants(ctx, tx)
		if err != nil {
			return err
		}
		needsStage, err = matchRecoveredGrantLedger(rows, bindings, nextEpoch)
		return err
	}, projection)
	if err != nil {
		return err
	}
	expectedProduct := original.Product
	expectedProduct.ClusterID, expectedProduct.Database = origin.Product.ClusterID, origin.Product.Database
	if snapshot != expectedProduct {
		return ErrIdentitySnapshot
	}
	if verifyOnly && needsStage {
		return grantadmin.ErrRecoveryGrants
	}
	var alive bool
	if err := barrier.QueryRow(ctx, "SELECT true").Scan(&alive); err != nil || !alive {
		return ErrIdentitySnapshot
	}
	if err := checkAuthority(ctx); err != nil {
		return err
	}
	if needsStage {
		result, err := tx.Exec(ctx, `UPDATE switchyard_identity.authorization_tenants AS t
			SET authority_epoch = $1, generation = source.next_generation
			FROM `+originalGrantRows+`
			WHERE t.tenant_id = source.tenant_id AND t.authority_epoch = source.authority_epoch AND t.generation = source.generation
			  AND t.pending_operation IS NULL`, nextEpoch)
		if err != nil || result.RowsAffected() != int64(len(bindings)) {
			return grantadmin.ErrRecoveryGrants
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return grantadmin.ErrRecoveryGrants
	}
	return checkAuthority(ctx)
}

func matchRecoveredGrantLedger(rows []grantadmin.RecoveredTenant, bindings []grantadmin.RecoveryBinding, nextEpoch string) (bool, error) {
	if len(rows) != len(bindings) {
		return false, grantadmin.ErrRecoveryGrants
	}
	var original, staged int
	for i, row := range rows {
		binding := bindings[i]
		before := binding.PreviousFence
		if row.TenantID != before.TenantID || row.Snapshot != before.Snapshot || before.AuthorityEpoch == nextEpoch {
			return false, grantadmin.ErrRecoveryGrants
		}
		switch {
		case row.Epoch == before.AuthorityEpoch && row.Generation == before.Generation:
			original++
		case row.Epoch == nextEpoch && row.Generation == binding.NextGeneration:
			staged++
		default:
			return false, grantadmin.ErrRecoveryGrants
		}
	}
	if original > 0 && staged > 0 {
		return false, grantadmin.ErrRecoveryGrants
	}
	return original > 0, nil
}
