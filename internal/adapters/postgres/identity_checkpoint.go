package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"regexp"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"switchyard/internal/domain"
)

const identitySchema = "switchyard_identity"
const maxIdentityRelations = 256
const maxIdentityCopyBytes = 1 << 30

var ErrIdentitySnapshot = errors.New("identity recovery snapshot is unavailable or outside the supported schema")
var recoverySchemaName = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

func ReadProductIdentityDatabase(ctx context.Context, pool *pgxpool.Pool) (domain.IdentityDatabase, error) {
	database := domain.IdentityDatabase{Schema: identitySchema}
	if err := pool.QueryRow(ctx, "SELECT system_identifier::text, current_database() FROM pg_control_system()").
		Scan(&database.ClusterID, &database.Database); err != nil {
		return domain.IdentityDatabase{}, identitySnapshotError("identify product PostgreSQL database", err)
	}
	return database, nil
}

// ReadIdentitySnapshot must run under a maintenance-sealed independent epoch.
// It drains all product writers, then takes the PostgreSQL data snapshots.
// Raw database rows go directly into a bounded digest and are never returned.
func ReadIdentitySnapshot(ctx context.Context, product, kratos *pgxpool.Pool, namespace, kratosSchema string) (domain.IdentitySnapshot, error) {
	return readIdentitySnapshot(ctx, product, kratos, namespace, kratosSchema, nil)
}

func readIdentitySnapshot(ctx context.Context, product, kratos *pgxpool.Pool, namespace, kratosSchema string, readProduct func(pgx.Tx) error) (domain.IdentitySnapshot, error) {
	empty := domain.IdentitySnapshot{}
	if product == nil || kratos == nil || namespace == "" || !recoverySchemaName.MatchString(kratosSchema) || kratosSchema == identitySchema {
		return empty, ErrIdentitySnapshot
	}
	barrier, err := lockIdentity(ctx, product, "SELECT pg_advisory_xact_lock($1::bigint)")
	if err != nil {
		return empty, err
	}
	defer rollback(barrier)
	administrator, err := recoveryAdministrator(ctx, barrier, namespace)
	if err != nil {
		return empty, err
	}
	productState, err := scanIdentityDataset(ctx, product, identitySchema, "", readProduct)
	if err != nil {
		return empty, fmt.Errorf("product identity: %w", err)
	}
	kratosState, err := scanIdentityDataset(ctx, kratos, kratosSchema, administrator, nil)
	if err != nil {
		return empty, fmt.Errorf("Kratos identity: %w", err)
	}
	// Confirm the PostgreSQL barrier connection survived the entire scan.
	var alive bool
	if err := barrier.QueryRow(ctx, "SELECT true").Scan(&alive); err != nil || !alive {
		return empty, identitySnapshotError("confirm maintenance barrier", err)
	}
	return domain.IdentitySnapshot{PrincipalBinding: namespace, Product: productState, Kratos: kratosState}, nil
}

func recoveryAdministrator(ctx context.Context, tx pgx.Tx, namespace string) (string, error) {
	var realm, administrator string
	if err := tx.QueryRow(ctx, `SELECT realm.namespace, boot.identity_id::text
		FROM switchyard_identity.session_realm realm CROSS JOIN switchyard_identity.bootstrap boot
		WHERE realm.singleton AND boot.sealed`).Scan(&realm, &administrator); err != nil || realm != namespace || administrator == "" {
		return "", identitySnapshotError("check sealed administrator and identity realm", err)
	}
	return administrator, nil
}

type identityRelation struct {
	name, kind string
	permanent  bool
}

func scanIdentityDataset(ctx context.Context, pool *pgxpool.Pool, schema, administrator string, read func(pgx.Tx) error) (domain.IdentityDataset, error) {
	empty := domain.IdentityDataset{}
	// Start this snapshot after the barrier has been granted. Taking an MVCC
	// snapshot in the lock acquisition statement can miss the last writer.
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead})
	if err != nil {
		return empty, identitySnapshotError("begin read-only snapshot", err)
	}
	defer rollback(tx)
	return inspectIdentityDataset(ctx, tx, schema, administrator, read, nil)
}

func inspectIdentityDataset(ctx context.Context, tx pgx.Tx, schema, administrator string, read func(pgx.Tx) error, previousGrants []byte) (domain.IdentityDataset, error) {
	empty := domain.IdentityDataset{}
	for _, sql := range []string{
		"SET LOCAL TIME ZONE 'UTC'", "SET LOCAL DateStyle = 'ISO, YMD'", "SET LOCAL bytea_output = 'hex'",
		"SET LOCAL extra_float_digits = 3", "SET LOCAL IntervalStyle = 'iso_8601'", "SET LOCAL row_security = off",
		"SET LOCAL search_path = pg_catalog",
	} {
		if _, err := tx.Exec(ctx, sql); err != nil {
			return empty, identitySnapshotError("set canonical connection options", err)
		}
	}
	if previousGrants != nil {
		if _, err := tx.Exec(ctx, `SELECT set_config('switchyard.recovery_grants', $1, true)`, string(previousGrants)); err != nil {
			return empty, identitySnapshotError("configure recovery grant projection", err)
		}
	}
	out := domain.IdentityDataset{Schema: schema}
	if err := tx.QueryRow(ctx, `SELECT system_identifier::text, current_database(), current_setting('server_version_num')::int / 10000
		FROM pg_control_system()`).Scan(&out.ClusterID, &out.Database, &out.MajorVersion); err != nil {
		return empty, identitySnapshotError("identify PostgreSQL cluster", err)
	}
	if administrator != "" {
		var exists bool
		identities := pgx.Identifier{schema, "identities"}.Sanitize()
		if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM "+identities+" WHERE id = $1::uuid)", administrator).Scan(&exists); err != nil || !exists {
			return empty, identitySnapshotError("confirm Kratos administrator exists", err)
		}
	}
	list, err := tx.Query(ctx, `SELECT c.relname, c.relkind::text, c.relpersistence = 'p'
		FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = $1 AND c.relkind IN ('r','S','p','f','m')
		ORDER BY c.relname COLLATE "C" LIMIT $2`, schema, maxIdentityRelations+1)
	if err != nil {
		return empty, identitySnapshotError("list identity relations", err)
	}
	relations, err := pgx.CollectRows(list, func(row pgx.CollectableRow) (identityRelation, error) {
		var relation identityRelation
		err := row.Scan(&relation.name, &relation.kind, &relation.permanent)
		return relation, err
	})
	if err != nil || len(relations) == 0 || len(relations) > maxIdentityRelations {
		return empty, identitySnapshotError("check identity relation bounds", err)
	}
	state := sha256.New()
	writeIdentityPart(state, []byte("switchyard.postgres.identity-dataset.v1"))
	writeIdentityPart(state, []byte(schema))
	remaining := int64(maxIdentityCopyBytes)
	tables := make(map[string]bool)
	for _, relation := range relations {
		if !relation.permanent {
			return empty, identitySnapshotError("identity relations must be durable", nil)
		}
		name := pgx.Identifier{schema, relation.name}.Sanitize()
		writeIdentityPart(state, []byte(relation.kind))
		writeIdentityPart(state, []byte(relation.name))
		switch relation.kind {
		case "r":
			if err := hashRelationColumns(ctx, tx, state, name); err != nil {
				return empty, fmt.Errorf("describe relation %s: %w", name, err)
			}
			data := sha256.New()
			copyOut := identityDigestWriter{digest: data, remaining: &remaining}
			copyQuery := `COPY (SELECT to_jsonb(t)::text FROM ` + name + ` AS t ORDER BY to_jsonb(t)::text COLLATE "C") TO STDOUT (ENCODING 'UTF8')`
			if previousGrants != nil && schema == identitySchema && relation.name == "authorization_tenants" {
				copyQuery = `COPY (SELECT document FROM (` + projectOriginalGrants + `) AS snapshot ORDER BY document COLLATE "C") TO STDOUT (ENCODING 'UTF8')`
			}
			command, err := tx.Conn().PgConn().CopyTo(ctx, &copyOut, copyQuery)
			if err != nil || command.RowsAffected() < 0 {
				return empty, identitySnapshotError("copy identity relation "+name, err)
			}
			writeIdentityPart(state, data.Sum(nil))
			out.Tables++
			tables[relation.name] = true
			out.Rows += command.RowsAffected()
		case "S":
			var last int64
			var called bool
			if err := tx.QueryRow(ctx, `SELECT last_value, is_called FROM `+name).Scan(&last, &called); err != nil {
				return empty, identitySnapshotError("read identity sequence "+name, err)
			}
			var typ string
			var start, increment, ceiling, floor, cache int64
			var cycle bool
			if err := tx.QueryRow(ctx, `SELECT seqtypid::regtype::text, seqstart, seqincrement, seqmax, seqmin, seqcache, seqcycle
				FROM pg_sequence WHERE seqrelid = $1::text::regclass`, name).
				Scan(&typ, &start, &increment, &ceiling, &floor, &cache, &cycle); err != nil {
				return empty, identitySnapshotError("describe identity sequence "+name, err)
			}
			writeIdentityPart(state, []byte(typ))
			writeIdentityPart(state, fmt.Appendf(nil, "%d %t %d %d %d %d %d %t", last, called, start, increment, ceiling, floor, cache, cycle))
			out.Sequences++
		default:
			return empty, identitySnapshotError("unsupported identity relation "+name, nil)
		}
	}
	required := []string{"identities", "identity_credentials", "identity_credential_identifiers", "sessions"}
	if schema == identitySchema {
		required = []string{"bootstrap", "authorization_tenants", "authorization_operations", "local_accounts",
			"local_session_admissions", "session_realm", "login_rate_state", "login_rate_buckets"}
	}
	for _, table := range required {
		if !tables[table] {
			return empty, identitySnapshotError("missing identity relation "+table, nil)
		}
	}
	if read != nil {
		if err := read(tx); err != nil {
			return empty, err
		}
	}
	out.Digest = hex.EncodeToString(state.Sum(nil))
	return out, nil
}

func hashRelationColumns(ctx context.Context, tx pgx.Tx, digest hash.Hash, name string) error {
	rows, err := tx.Query(ctx, `SELECT a.attname, pg_catalog.format_type(a.atttypid, a.atttypmod), a.attnotnull,
		COALESCE(pg_get_expr(d.adbin, d.adrelid), ''), a.attidentity::text, a.attgenerated::text
		FROM pg_attribute a LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
		WHERE a.attrelid = $1::text::regclass AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attnum`, name)
	if err != nil {
		return identitySnapshotError("load column definitions", err)
	}
	defer rows.Close()
	definitions := sha256.New()
	for rows.Next() {
		var column, typ, expr, identity, generated string
		var required bool
		if err := rows.Scan(&column, &typ, &required, &expr, &identity, &generated); err != nil {
			return identitySnapshotError("read column definitions", err)
		}
		for _, value := range []string{column, typ, expr, identity, generated} {
			writeIdentityPart(definitions, []byte(value))
		}
		if required {
			writeIdentityPart(definitions, []byte{1})
		} else {
			writeIdentityPart(definitions, []byte{0})
		}
	}
	if err := rows.Err(); err != nil {
		return identitySnapshotError("read column definitions", err)
	}
	writeIdentityPart(digest, definitions.Sum(nil))
	rows.Close()
	metadata, err := tx.Query(ctx, `SELECT conname, pg_get_constraintdef(oid), convalidated
		FROM pg_constraint WHERE conrelid = $1::text::regclass ORDER BY conname COLLATE "C"`, name)
	if err != nil {
		return identitySnapshotError("load constraint definitions", err)
	}
	defer metadata.Close()
	constraints := sha256.New()
	for metadata.Next() {
		var name, definition string
		var validated bool
		if err := metadata.Scan(&name, &definition, &validated); err != nil {
			return identitySnapshotError("read constraint definitions", err)
		}
		writeIdentityPart(constraints, []byte(name))
		writeIdentityPart(constraints, []byte(definition))
		if validated {
			writeIdentityPart(constraints, []byte{1})
		} else {
			writeIdentityPart(constraints, []byte{0})
		}
	}
	if err := metadata.Err(); err != nil {
		return identitySnapshotError("read constraint definitions", err)
	}
	writeIdentityPart(digest, constraints.Sum(nil))
	return nil
}

type identityDigestWriter struct {
	digest    hash.Hash
	remaining *int64
}

func (w *identityDigestWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > *w.remaining {
		return 0, ErrIdentitySnapshot
	}
	*w.remaining -= int64(len(p))
	return w.digest.Write(p)
}

func writeIdentityPart(digest hash.Hash, value []byte) {
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(value)))
	_, _ = digest.Write(length[:])
	_, _ = digest.Write(value)
}

func identitySnapshotError(stage string, err error) error {
	// PostgreSQL errors may contain row values. Record only the operation
	// and SQLSTATE. Both CLI and recovery authority stay free of raw rows.
	var pgError *pgconn.PgError
	if errors.As(err, &pgError) {
		return fmt.Errorf("%w: %s (SQLSTATE %s)", ErrIdentitySnapshot, stage, pgError.Code)
	}
	return fmt.Errorf("%w: %s", ErrIdentitySnapshot, stage)
}
