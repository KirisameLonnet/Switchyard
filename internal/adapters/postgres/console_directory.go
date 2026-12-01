package postgres

import (
	"context"

	"switchyard/internal/auth/grantadmin"
	"switchyard/internal/controller"
)

// ListConsoleTenantCandidates discovers IDs only. The caller must verify each
// tenant's active etcd authorization snapshot before exposing any identifier.
func (l *GrantLedger) ListConsoleTenantCandidates(ctx context.Context) ([]string, error) {
	rows, err := l.pool.Query(ctx, `SELECT tenant_id FROM switchyard_identity.authorization_tenants
		WHERE auth_revision > 0 ORDER BY tenant_id COLLATE "C" LIMIT $1`, grantadmin.MaxRecoveryTenants+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var tenant string
		if err := rows.Scan(&tenant); err != nil {
			return nil, err
		}
		if len(out) == grantadmin.MaxRecoveryTenants {
			return nil, controller.ErrAuthorizationUnknown
		}
		out = append(out, tenant)
	}
	return out, rows.Err()
}
