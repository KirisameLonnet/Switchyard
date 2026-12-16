package postgres

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"switchyard/internal/service/accountreplication"
)

// maxDivergentRows caps the rows reported per table.
const maxDivergentRows = 100

// ReplicationCompare compares the rows published by this site's publication
// with the same tables on the peer site. local must be a connection to the
// database that holds the published tables (for the Kratos subscription that is
// the Kratos database, not the product database); peer is a read-only
// connection to the same database on the peer. Only md5 digests of the
// published columns are compared: a per-table aggregate first, and per-row
// digests only for a table whose aggregate differs. Row contents never leave
// the database.
type ReplicationCompare struct {
	local, peer  *pgxpool.Pool
	subscription string
}

var _ accountreplication.Comparer = (*ReplicationCompare)(nil)

func NewReplicationCompare(local, peer *pgxpool.Pool, subscription string) (*ReplicationCompare, error) {
	if local == nil || peer == nil || subscription == "" || len(subscription) > 63 {
		return nil, ErrUnavailable
	}
	return &ReplicationCompare{local: local, peer: peer, subscription: subscription}, nil
}

const publishedTablesQuery = `
SELECT p.schemaname, p.tablename, p.attnames
FROM pg_publication_tables p
WHERE p.pubname IN (SELECT unnest(subpublications) FROM pg_subscription WHERE subname = $1)
ORDER BY p.schemaname, p.tablename`

const primaryKeyQuery = `
SELECT a.attname
FROM pg_index i
JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY (i.indkey)
WHERE i.indrelid = $1::regclass AND i.indisprimary
ORDER BY array_position(i.indkey::int2[], a.attnum)`

type publishedTable struct {
	name    string
	quoted  string
	columns []string
	key     []string
}

func quoteAll(names []string) string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = pgx.Identifier{n}.Sanitize()
	}
	return strings.Join(out, ", ")
}

func (t publishedTable) rowSQL() string {
	return fmt.Sprintf(`SELECT ROW(%s)::text AS pk, md5(ROW(%s)::text) AS h FROM %s`,
		quoteAll(t.key), quoteAll(t.columns), t.quoted)
}

func (t publishedTable) digestSQL() string {
	return `SELECT count(*), COALESCE(md5(string_agg(pk || '=' || h, ',' ORDER BY pk COLLATE "C")), '') FROM (` + t.rowSQL() + `) x`
}

func (c *ReplicationCompare) tables(ctx context.Context) ([]publishedTable, error) {
	rows, err := c.local.Query(ctx, publishedTablesQuery, c.subscription)
	if err != nil {
		return nil, ErrUnavailable
	}
	var out []publishedTable
	for rows.Next() {
		var schema, name string
		var cols []string
		if err := rows.Scan(&schema, &name, &cols); err != nil {
			rows.Close()
			return nil, ErrUnavailable
		}
		out = append(out, publishedTable{name: schema + "." + name, quoted: pgx.Identifier{schema, name}.Sanitize(), columns: cols})
	}
	rows.Close()
	if rows.Err() != nil || len(out) == 0 {
		// No published tables means the connection points at the wrong database
		// or the subscription is missing; do not read that as "equal".
		return nil, ErrUnavailable
	}
	for i := range out {
		keyRows, err := c.local.Query(ctx, primaryKeyQuery, out[i].quoted)
		if err != nil {
			return nil, ErrUnavailable
		}
		for keyRows.Next() {
			var col string
			if err := keyRows.Scan(&col); err != nil {
				keyRows.Close()
				return nil, ErrUnavailable
			}
			out[i].key = append(out[i].key, col)
		}
		keyRows.Close()
		if keyRows.Err() != nil || len(out[i].key) == 0 || len(out[i].columns) == 0 {
			return nil, ErrUnavailable
		}
	}
	return out, nil
}

// peerError separates "the peer cannot be reached" from a SQL failure.
func peerError(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && !strings.HasPrefix(pgErr.Code, "08") && !strings.HasPrefix(pgErr.Code, "57") {
		return ErrUnavailable
	}
	return accountreplication.ErrPeerUnreachable
}

type digest struct {
	count int64
	hash  string
}

func readDigest(ctx context.Context, pool *pgxpool.Pool, t publishedTable) (digest, error) {
	var d digest
	err := pool.QueryRow(ctx, t.digestSQL()).Scan(&d.count, &d.hash)
	return d, err
}

func readRows(ctx context.Context, pool *pgxpool.Pool, t publishedTable) (map[string]string, error) {
	rows, err := pool.Query(ctx, t.rowSQL())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]string)
	for rows.Next() {
		var pk, h string
		if err := rows.Scan(&pk, &h); err != nil {
			return nil, err
		}
		out[pk] = h
	}
	return out, rows.Err()
}

// Compare returns the rows that differ right now. The two reads are not one
// snapshot, so the monitor requires a row to differ on consecutive cycles.
func (c *ReplicationCompare) Compare(ctx context.Context) ([]accountreplication.Divergence, error) {
	tables, err := c.tables(ctx)
	if err != nil {
		return nil, err
	}
	var out []accountreplication.Divergence
	for _, t := range tables {
		peerDigest, err := readDigest(ctx, c.peer, t)
		if err != nil {
			return nil, peerError(err)
		}
		localDigest, err := readDigest(ctx, c.local, t)
		if err != nil {
			return nil, ErrUnavailable
		}
		if localDigest == peerDigest {
			continue
		}
		peerRows, err := readRows(ctx, c.peer, t)
		if err != nil {
			return nil, peerError(err)
		}
		localRows, err := readRows(ctx, c.local, t)
		if err != nil {
			return nil, ErrUnavailable
		}
		var found []accountreplication.Divergence
		for pk, h := range localRows {
			if ph, ok := peerRows[pk]; !ok || ph != h {
				found = append(found, accountreplication.Divergence{Table: t.name, Key: pk})
			}
		}
		for pk := range peerRows {
			if _, ok := localRows[pk]; !ok {
				found = append(found, accountreplication.Divergence{Table: t.name, Key: pk})
			}
		}
		sort.Slice(found, func(i, j int) bool { return found[i].Key < found[j].Key })
		if len(found) > maxDivergentRows {
			found = found[:maxDivergentRows]
		}
		out = append(out, found...)
	}
	return out, nil
}
