package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

	"switchyard/internal/auth/grantadmin"
	"switchyard/internal/auth/oryauth"
	"switchyard/internal/domain"
)

// ReadPreparedGrantChange loads an exact immutable grant operation, including
// incomplete operations whose authorization fence is temporarily closed.
// The caller verifies the authenticated request and its authority epoch.
func (l *GrantLedger) ReadPreparedGrantChange(ctx context.Context, tenant, operation string) (grantadmin.Prepared, bool, error) {
	bounded, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	tx, err := l.pool.BeginTx(bounded, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return grantadmin.Prepared{}, false, grantadmin.ErrUnknown
	}
	defer rollback(tx)
	prepared, phase, err := readGrantPlan(bounded, tx, tenant, operation)
	if err != nil {
		return grantadmin.Prepared{}, false, err
	}
	return prepared, phase != "", nil
}

// AccountAdministratorTenants narrows the active fence checks to tenants where
// the account is an administrator in the active or pending grant snapshot.
func (l *GrantLedger) AccountAdministratorTenants(ctx context.Context, actor string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	rows, err := l.pool.Query(ctx, `SELECT tenant.tenant_id
		FROM switchyard_identity.authorization_tenants tenant
		WHERE EXISTS (
			SELECT 1 FROM LATERAL (
				SELECT operation_id, plan FROM switchyard_identity.authorization_operations
				WHERE tenant_id = tenant.tenant_id ORDER BY preparation_revision DESC LIMIT 2
			) recent
			CROSS JOIN LATERAL jsonb_array_elements(recent.plan #> '{Commit,grants}') grant_row
			WHERE (recent.operation_id = tenant.pending_operation OR recent.plan #>> '{After,PGRevision}' = tenant.auth_revision::text)
			AND grant_row->>'actor' = $1 AND grant_row->>'resource' = tenant.tenant_id AND grant_row->>'operation' = $2
		)
		ORDER BY tenant.tenant_id`, actor, domain.AuthOperationTenantManage)
	if err != nil {
		return nil, grantadmin.ErrUnknown
	}
	defer rows.Close()
	var tenants []string
	for rows.Next() {
		var tenant string
		if rows.Scan(&tenant) != nil {
			return nil, grantadmin.ErrUnknown
		}
		tenants = append(tenants, tenant)
	}
	if rows.Err() != nil {
		return nil, grantadmin.ErrUnknown
	}
	return tenants, nil
}

func (l *GrantLedger) GetLocalMemberAccount(ctx context.Context, namespace, username string) (grantadmin.MemberAccount, error) {
	bounded, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	row := l.pool.QueryRow(bounded, `SELECT identity_id::text, username, disabled,
		pending_password_flow IS NOT NULL OR pending_password_reset IS NOT NULL
		FROM switchyard_identity.local_accounts WHERE username = $1`, username)
	account, err := scanMemberAccount(namespace, row)
	if errors.Is(err, pgx.ErrNoRows) {
		return grantadmin.MemberAccount{}, grantadmin.ErrMemberNotFound
	}
	return account, err
}

func (l *GrantLedger) ReadLocalMemberAccounts(ctx context.Context, namespace string, actorIDs []string) (map[string]grantadmin.MemberAccount, error) {
	accounts := make(map[string]grantadmin.MemberAccount, len(actorIDs))
	if len(actorIDs) == 0 {
		return accounts, nil
	}
	bounded, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	// LocalPrincipalID length-prefixes the namespace and canonical UUID. Keep
	// the lookup scoped to the requested actors and verify each returned actor
	// with the Go implementation before adding it to the result.
	rows, err := l.pool.Query(bounded, `SELECT identity_id::text, COALESCE(username, ''), disabled,
		pending_password_flow IS NOT NULL OR pending_password_reset IS NOT NULL
		FROM switchyard_identity.local_accounts
		WHERE ('ory:v1:' || encode(sha256(
			convert_to('switchyard/ory-principal/v1', 'UTF8') || int8send(octet_length($1::text)::bigint) ||
			convert_to($1, 'UTF8') || int8send(36) || convert_to(identity_id::text, 'UTF8')),
			'hex')) = ANY($2::text[])`, namespace, actorIDs)
	if err != nil {
		return nil, grantadmin.ErrUnknown
	}
	defer rows.Close()
	requested := make(map[string]struct{}, len(actorIDs))
	for _, actor := range actorIDs {
		requested[actor] = struct{}{}
	}
	for rows.Next() {
		account, err := scanMemberAccount(namespace, rows)
		if _, ok := requested[account.ActorID]; err != nil || !ok {
			return nil, grantadmin.ErrUnknown
		}
		accounts[account.ActorID] = account
	}
	if rows.Err() != nil {
		return nil, grantadmin.ErrUnknown
	}
	return accounts, nil
}

func scanMemberAccount(namespace string, row interface{ Scan(...any) error }) (grantadmin.MemberAccount, error) {
	var account grantadmin.MemberAccount
	var id string
	var disabled, pending bool
	if err := row.Scan(&id, &account.Username, &disabled, &pending); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return account, err
		}
		return account, grantadmin.ErrUnknown
	}
	actor, err := oryauth.LocalPrincipalID(namespace, id)
	if err != nil {
		return account, grantadmin.ErrUnknown
	}
	account.ActorID = actor
	account.State = grantadmin.MemberAccountActive
	if disabled {
		account.State = grantadmin.MemberAccountDisabled
	} else if pending {
		account.State = grantadmin.MemberAccountPending
	}
	return account, nil
}
