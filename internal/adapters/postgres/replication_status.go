package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"switchyard/internal/service/accountreplication"
)

// ReplicationStatus reads the state of one local logical replication
// subscription from the PostgreSQL 18 catalogs. These catalogs are cluster
// wide, so a connection to the product database can watch the subscription of
// another database such as Kratos; subscription names must be unique in the
// cluster. It needs no privilege beyond the default read access to
// pg_subscription (without conninfo), pg_stat_subscription and
// pg_stat_subscription_stats. The confl_* columns exist only from PostgreSQL
// 18; on an older server the query fails and Sample returns an error rather
// than reading the conflicts as zero.
type ReplicationStatus struct {
	pool *pgxpool.Pool
	name string
}

var _ accountreplication.Source = (*ReplicationStatus)(nil)

func NewReplicationStatus(pool *pgxpool.Pool, subscription string) (*ReplicationStatus, error) {
	if pool == nil || subscription == "" || len(subscription) > 63 {
		return nil, ErrUnavailable
	}
	return &ReplicationStatus{pool: pool, name: subscription}, nil
}

const replicationStatusQuery = `
SELECT s.subenabled,
       EXISTS (SELECT 1 FROM pg_stat_subscription w
               WHERE w.subid = s.oid AND w.relid IS NULL AND w.pid IS NOT NULL),
       COALESCE((SELECT st.confl_insert_exists + st.confl_update_exists
                        + st.confl_multiple_unique_conflicts
                 FROM pg_stat_subscription_stats st WHERE st.subid = s.oid), 0)::bigint,
       COALESCE((SELECT st.confl_update_origin_differs + st.confl_update_missing
                        + st.confl_delete_origin_differs + st.confl_delete_missing
                 FROM pg_stat_subscription_stats st WHERE st.subid = s.oid), 0)::bigint
FROM pg_subscription s
WHERE s.subname = $1
LIMIT 1`

func (r *ReplicationStatus) Sample(ctx context.Context) (accountreplication.Sample, error) {
	var out accountreplication.Sample
	err := r.pool.QueryRow(ctx, replicationStatusQuery, r.name).Scan(&out.Enabled, &out.ApplyRunning, &out.Conflicts, &out.Informational)
	if errors.Is(err, pgx.ErrNoRows) {
		return accountreplication.Sample{}, nil
	}
	if err != nil {
		return accountreplication.Sample{}, ErrUnavailable
	}
	out.Exists = true
	return out, nil
}
