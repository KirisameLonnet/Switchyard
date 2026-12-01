package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5/pgxpool"

	"switchyard/internal/domain"
)

type AuditProjection struct{ pool *pgxpool.Pool }

func NewAuditProjection(pool *pgxpool.Pool) *AuditProjection {
	return &AuditProjection{pool: pool}
}

// ProjectAudit inserts replayed facts and fails on a conflicting existing
// projection. The database client is never used to update network intent.
func (p *AuditProjection) ProjectAudit(ctx context.Context, events []domain.AuditEvent) error {
	if len(events) == 0 {
		return nil
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, event := range events {
		if !event.Valid() {
			return errors.New("invalid audit event")
		}
		raw, err := json.Marshal(event)
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO switchyard_audit.events (tenant_id, event_id, resource_id, event_data)
			VALUES ($1, $2, $3, $4) ON CONFLICT (tenant_id, event_id) DO NOTHING`, event.TenantID, event.ID, event.ResourceID, raw)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 0 {
			continue
		}
		var resource string
		var existing []byte
		err = tx.QueryRow(ctx, `SELECT resource_id, event_data FROM switchyard_audit.events
			WHERE tenant_id = $1 AND event_id = $2`, event.TenantID, event.ID).Scan(&resource, &existing)
		if err != nil || resource != event.ResourceID || !bytes.Equal(existing, raw) {
			return errors.New("audit projection disagrees with source")
		}
	}
	return tx.Commit(ctx)
}
