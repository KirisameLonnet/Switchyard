//go:build switchyard_isolated_test

package main

import (
	"context"
	"net/http"
	"net/http/cookiejar"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

func serveTestIdentityMaintenance(t *testing.T, ctx context.Context, dir string, config serveConfig, pem, password []byte, identity string, signedIn *http.Client) {
	t.Helper()
	fresh := func() (*http.Client, string, []byte) {
		t.Helper()
		jar, err := cookiejar.New(nil)
		if err != nil {
			t.Fatal(err)
		}
		replica := serveTestClient(t, "127.0.0.1:8444", pem, jar)
		action, csrf := serveTestLoginFlow(t, ctx, replica)
		credentials := []byte(testJSON(t, map[string]string{
			"method": "password", "identifier": "local-admin", "password": string(password), "csrf_token": csrf,
		}))
		return replica, action, credentials
	}
	replica, action, credentials := fresh()
	defer clear(credentials)
	previous, previousAction, previousCredentials := fresh()
	defer clear(previousCredentials)
	pool, err := pgxpool.New(ctx, isolatedBootstrapDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if _, err := pool.Exec(ctx, `CREATE FUNCTION switchyard_identity.pause_fixture_admission() RETURNS trigger
		LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock(38779); RETURN NEW; END; $$;
		CREATE TRIGGER pause_fixture_admission BEFORE INSERT ON switchyard_identity.local_session_admissions
		FOR EACH ROW EXECUTE FUNCTION switchyard_identity.pause_fixture_admission()`); err != nil {
		t.Fatal(err)
	}
	block, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer block.Rollback(ctx)
	if _, err := block.Exec(ctx, "SELECT pg_advisory_xact_lock(38779)"); err != nil {
		t.Fatal(err)
	}
	type outcome struct {
		code int
		err  error
	}
	pending := make(chan outcome, 1)
	go func() {
		code, _, err := serveTestExchange(ctx, previous, http.MethodPost, previousAction, previousCredentials, true)
		pending <- outcome{code, err}
	}()
	advisoryWait := func(pattern string) bool {
		var n int
		err := pool.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()
			AND wait_event_type = 'Lock' AND wait_event = 'advisory' AND query LIKE $1`, pattern).Scan(&n)
		return err == nil && n == 1
	}
	waitServeTest(t, ctx, nil, func() bool { return advisoryWait("INSERT INTO switchyard_identity.local_session_admissions%") })
	seal := filepath.Join(dir, "identity-maintenance.json")
	writeServeTestJSON(t, seal, maintenanceConfig{Intent: config.ETCD, Recovery: config.Recovery,
		Identity: &identityMaintenanceConfig{PostgresDSN: isolatedBootstrapDSN, PrincipalBinding: config.Ory.PrincipalBinding}})
	closed := make(chan error, 1)
	go func() { closed <- exec.CommandContext(ctx, "/tmp/switchyard", "maintenance", "--config", seal).Run() }()
	waitServeTest(t, ctx, closed, func() bool { return advisoryWait("SELECT pg_advisory_xact_lock($1::bigint)") })
	for _, request := range []struct {
		label, method, path string
		client              *http.Client
		body                []byte
	}{
		{"valid prepared login on replica two", http.MethodPost, action, replica, credentials},
		{"new login flow on replica one", http.MethodGet, "/self-service/login/browser", signedIn, nil},
		{"existing session settings on replica one", http.MethodGet, "/self-service/settings/browser", signedIn, nil},
		{"existing session logout on replica one", http.MethodPost, "/self-service/logout", signedIn, nil},
	} {
		if code, _ := serveTestRequest(t, ctx, request.client, request.method, request.path, request.body, true); code != http.StatusServiceUnavailable {
			t.Errorf("%s returned %d during identity maintenance", request.label, code)
		}
	}
	operator := filepath.Join(dir, "account-maintenance.json")
	writeServeTestJSON(t, operator, accountOperatorConfig{Intent: config.ETCD, Recovery: config.Recovery, PostgresDSN: isolatedBootstrapDSN,
		BootstrapSocket: isolatedBootstrapSocket, PrincipalBinding: config.Ory.PrincipalBinding})
	output, err := exec.CommandContext(ctx, "/tmp/switchyard", "disable-account", "--config", operator, "--identity", identity).CombinedOutput()
	if err == nil || !strings.Contains(string(output), "authority is unavailable or this writer is fenced") {
		t.Errorf("actual account operator did not report the authority fence during maintenance")
	}
	select {
	case err := <-closed:
		t.Fatalf("maintenance returned before the admitted login drained: %v", err)
	default:
	}
	if err := block.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if got := <-pending; got.err != nil || got.code != http.StatusOK {
		t.Fatalf("login admitted before sealing did not drain: %d, %v", got.code, got.err)
	}
	if err := <-closed; err != nil {
		t.Fatalf("maintenance could not confirm quiescence: %v", err)
	}
	var sessions int
	var credentialVersion int64
	if err := pool.QueryRow(ctx, `SELECT count(*), a.credential_version FROM switchyard_identity.local_session_admissions s
		JOIN switchyard_identity.local_accounts a USING (identity_id) WHERE a.identity_id = $1 GROUP BY a.credential_version`, identity).
		Scan(&sessions, &credentialVersion); err != nil || sessions != 2 || credentialVersion != 1 {
		t.Fatalf("unexpected post-maintenance identity state: sessions=%d, version=%d, err=%v", sessions, credentialVersion, err)
	}
	t.Log("both real replicas and the account operator stopped new identity operations; maintenance waited for the pre-admitted PostgreSQL/Kratos operation")
}
