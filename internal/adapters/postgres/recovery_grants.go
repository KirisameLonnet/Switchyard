package postgres

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"switchyard/internal/auth/grantadmin"
	"switchyard/internal/domain"
)

// ReadIdentitySnapshotAndGrants binds the grant rows to the same MVCC
// snapshot that produced the product identity digest.
func ReadIdentitySnapshotAndGrants(ctx context.Context, product, kratos *pgxpool.Pool, namespace, kratosSchema string) (domain.IdentitySnapshot, []grantadmin.RecoveredTenant, error) {
	var tenants []grantadmin.RecoveredTenant
	snapshot, err := readIdentitySnapshot(ctx, product, kratos, namespace, kratosSchema, func(tx pgx.Tx) error {
		var err error
		tenants, err = readRecoveryGrants(ctx, tx)
		return err
	})
	if err != nil {
		return domain.IdentitySnapshot{}, nil, err
	}
	return snapshot, tenants, nil
}

func readRecoveryGrants(ctx context.Context, tx pgx.Tx) ([]grantadmin.RecoveredTenant, error) {
	var pending bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM switchyard_identity.authorization_tenants WHERE pending_operation IS NOT NULL)
		OR EXISTS (SELECT 1 FROM switchyard_identity.authorization_operations WHERE phase <> 'complete')`).Scan(&pending); err != nil || pending {
		return nil, grantadmin.ErrRecoveryGrants
	}
	rows, err := tx.Query(ctx, `SELECT tenant.tenant_id, tenant.authority_epoch, tenant.generation, tenant.auth_revision, tenant.snapshot,
		latest.operation_id, latest.preparation_revision, latest.plan
		FROM switchyard_identity.authorization_tenants AS tenant
		LEFT JOIN LATERAL (
			SELECT operation_id, preparation_revision, plan
			FROM switchyard_identity.authorization_operations
			WHERE tenant_id = tenant.tenant_id
			ORDER BY preparation_revision DESC LIMIT 1
		) AS latest ON true
		ORDER BY tenant.tenant_id COLLATE "C" LIMIT $1`, grantadmin.MaxRecoveryTenants+1)
	if err != nil {
		return nil, grantadmin.ErrRecoveryGrants
	}
	var tenants []grantadmin.RecoveredTenant
	defer rows.Close()
	for rows.Next() {
		var item grantadmin.RecoveredTenant
		var generation, revision int64
		var preparation *int64
		var operation *string
		var snapshot, plan []byte
		if err := rows.Scan(&item.TenantID, &item.Epoch, &generation, &revision, &snapshot, &operation, &preparation, &plan); err != nil ||
			item.TenantID == "" || item.Epoch == "" || generation <= 0 || revision <= 0 || preparation == nil || *preparation <= 0 || operation == nil ||
			json.Unmarshal(snapshot, &item.Snapshot) != nil || json.Unmarshal(plan, &item.Last.Plan) != nil ||
			item.Snapshot.PGRevision != uint64(revision) || item.Last.TenantID != item.TenantID || item.Last.OperationID != *operation ||
			item.Last.After != item.Snapshot {
			return nil, grantadmin.ErrRecoveryGrants
		}
		item.Generation = uint64(generation)
		item.Last.Preparation = uint64(*preparation)
		item.Last.Complete = true
		if item.Last.Validate() != nil || len(tenants) == grantadmin.MaxRecoveryTenants {
			return nil, grantadmin.ErrRecoveryGrants
		}
		tenants = append(tenants, item)
	}
	if rows.Err() != nil {
		return nil, grantadmin.ErrRecoveryGrants
	}
	return tenants, nil
}
