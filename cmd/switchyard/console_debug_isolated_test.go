//go:build switchyard_isolated_test

package main

import (
	"context"
	"encoding/base64"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"
)

// This mode is only compiled into the isolated fixture binary. It never
// changes the product bootstrap/password policy or production identities.
func consoleDebugMode() bool {
	return os.Getenv("SWITCHYARD_CONSOLE_DEBUG") == "1" && os.Getenv("SWITCHYARD_SERVE_TEST_MODE") == inventoryConsoleMode
}

func consoleFixtureOrigin() string {
	if consoleDebugMode() {
		if ip, err := netip.ParseAddr(os.Getenv("SWITCHYARD_CONSOLE_DEBUG_LISTEN_IP")); err == nil && ip.Is4() {
			port := "8443"
			if value := os.Getenv("SWITCHYARD_CONSOLE_DEBUG_LISTEN_PORT"); value != "" {
				if n, e := strconv.Atoi(value); e == nil && n >= 1024 && n <= 65535 {
					port = value
				}
			}
			return "https://" + net.JoinHostPort(ip.String(), port)
		}
	}
	return "https://127.0.0.1:8443"
}

func seedConsoleDebugPolicy(t *testing.T, ctx context.Context, client *http.Client) {
	t.Helper()
	for _, tenant := range []string{"tenant-a", "tenant-control"} {
		intent := []byte(testJSON(t, map[string]any{"schemaVersion": "switchyard.intent.v1", "tenantId": tenant,
			"rules": []any{}, "addressGroups": []any{}, "defaultAction": map[string]string{"kind": "block"}}))
		body := []byte(testJSON(t, map[string]any{"tenantId": tenant, "resourceId": "policy", "requestId": "debug-seed-policy",
			"idempotencyKey": "debug-seed-policy", "createIfAbsent": true, "intentJson": base64.StdEncoding.EncodeToString(intent)}))
		if code, _ := serveTestRequest(t, ctx, client, http.MethodPost, "/v1/intent:submit", body, true); code != http.StatusOK {
			t.Fatalf("debug policy seed returned %d", code)
		}
	}
}

func holdConsoleDebug(t *testing.T, ctx context.Context) {
	t.Helper()
	// Seed the explicitly requested development credential into this fresh,
	// network-none test database, after the real bootstrap and login checks.
	pool, err := pgxpool.New(ctx, isolatedBootstrapDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	hash, err := bcrypt.GenerateFromPassword([]byte("admin"), bcrypt.DefaultCost)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	var identity string
	if err := tx.QueryRow(ctx, `UPDATE identities SET traits = jsonb_set(traits::jsonb, '{username}', '"admin"'::jsonb)
		WHERE traits::jsonb->>'username' = 'local-admin' RETURNING id`).Scan(&identity); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`UPDATE identity_credentials SET config = jsonb_set(config::jsonb, '{hashed_password}', to_jsonb($1::text)) WHERE identity_id = $2 AND config::jsonb ? 'hashed_password'`, []any{string(hash), identity}},
		{`UPDATE identity_credential_identifiers SET identifier = 'admin' WHERE identity_credential_id IN (SELECT id FROM identity_credentials WHERE identity_id = $1) AND identifier = 'local-admin'`, []any{identity}},
		{`UPDATE switchyard_identity.local_accounts SET username = 'admin' WHERE identity_id = $1 AND username = 'local-admin'`, []any{identity}},
	} {
		result, err := tx.Exec(ctx, statement.sql, statement.args...)
		if err != nil || result.RowsAffected() != 1 {
			t.Fatalf("debug credential seed failed: %v", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	writeServeTestFile(t, "/tmp/console-ready", []byte("ready\n"))
	if personalNetworkFixture() {
		t.Log("DEBUG READY: real services waiting for native GNS3 node reports; no synthetic inventory")
	} else {
		t.Log("DEBUG READY: real services with seeded development identity; synthetic signed inventory; this hold is not an acceptance test")
	}
	<-ctx.Done()
}
