//go:build switchyard_isolated_test

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
)

func serveTestPasswordChange(t *testing.T, ctx context.Context, dir string, config serveConfig, pem, original []byte,
	readPath string, firstReplica *os.Process, browser, peer *http.Client, jar *cookiejar.Jar,
	relay *serveTestRelay,
) {
	t.Helper()
	const (
		settings = "/self-service/settings"
		first    = "127.0.0.1:8443"
		second   = "127.0.0.1:8444"
	)
	secret := func() string {
		t.Helper()
		var bytes [22]byte
		if _, err := rand.Read(bytes[:]); err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(bytes[:])
	}
	middle, latest := secret(), secret()
	origin, _ := url.Parse(serveTestOrigin)
	login := func(browser *http.Client, password string, expect int) {
		t.Helper()
		path, token := serveTestLoginFlow(t, ctx, browser)
		body := []byte(testJSON(t, map[string]string{"method": "password", "identifier": "local-admin", "password": password, "csrf_token": token}))
		defer clear(body)
		if status, _ := serveTestRequest(t, ctx, browser, http.MethodPost, path, body, true); status != expect {
			t.Fatalf("password credential status %d, want %d", status, expect)
		}
	}
	payload := func(password, token string) []byte {
		t.Helper()
		return []byte(testJSON(t, map[string]string{"method": "password", "password": password, "csrf_token": token}))
	}
	path, token := serveTestFlow(t, ctx, peer, settings)
	same := payload(string(original), token)
	defer clear(same)
	if status, _ := serveTestRequest(t, ctx, peer, http.MethodPost, path, same, false); status != http.StatusForbidden {
		t.Fatalf("cross-origin password update returned %d", status)
	}
	if status, _ := serveTestRequest(t, ctx, peer, http.MethodPost, path, same, true); status != http.StatusBadRequest {
		t.Fatalf("unchanged password returned %d", status)
	}
	if status, _ := serveTestRequest(t, ctx, browser, http.MethodGet, readPath, nil, false); status != http.StatusOK {
		t.Fatalf("definitive provider rejection closed a valid session: %d", status)
	}
	oldCookies := jar.Cookies(origin)
	path, token = serveTestFlow(t, ctx, peer, settings)
	newPassword := payload(middle, token)
	defer clear(newPassword)
	if status, _ := serveTestRequest(t, ctx, peer, http.MethodPost, path, newPassword, true); status != http.StatusNoContent {
		t.Fatalf("same-origin password change returned %d", status)
	}
	stale, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	stale.SetCookies(origin, oldCookies)
	oldBrowsers := []*http.Client{serveTestClient(t, first, pem, stale), serveTestClient(t, second, pem, stale)}
	for _, old := range oldBrowsers {
		serveTestDeniedSessionRead(t, ctx, old, readPath, http.StatusUnauthorized, "UNAUTHENTICATED")
	}
	login(browser, middle, http.StatusOK)
	assertFresh := func() {
		t.Helper()
		for _, fresh := range []*http.Client{browser, peer} {
			status, body := serveTestRequest(t, ctx, fresh, http.MethodGet, readPath, nil, false)
			var result v1.GetCurrentIntentResponse
			if status != http.StatusOK || protojson.Unmarshal(body, &result) != nil || len(result.IntentJson) == 0 {
				t.Fatalf("new session could not read the protected intent: HTTP %d", status)
			}
		}
	}
	assertFresh()
	func() {
		relay.setBlocked(true)
		defer relay.setBlocked(false)
		for _, client := range append(oldBrowsers, browser, peer) {
			serveTestDeniedSessionRead(t, ctx, client, readPath, http.StatusServiceUnavailable, "INTENT_UNAVAILABLE")
		}
	}()
	assertFresh()
	t.Log("both replicas returned 401 without intent data for the old self-password Cookie, 200 with intent data for the fresh Cookie, and 503 without data for both during the provider fault")

	pool, err := pgxpool.New(ctx, isolatedBootstrapDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	_, err = pool.Exec(ctx, `
		CREATE FUNCTION switchyard_identity.test_pause_password_completion() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
		    IF NEW.credential_version > OLD.credential_version AND OLD.pending_password_flow IS NOT NULL THEN
		        PERFORM pg_advisory_xact_lock(38778);
		    END IF;
		    RETURN NEW;
		END $$;
		CREATE TRIGGER test_pause_password_completion BEFORE UPDATE
		ON switchyard_identity.local_accounts FOR EACH ROW EXECUTE FUNCTION switchyard_identity.test_pause_password_completion();
		CREATE FUNCTION switchyard_identity.test_pause_old_password_login() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
		    PERFORM pg_advisory_xact_lock(38779);
		    RETURN NEW;
		END $$;
		CREATE TRIGGER test_pause_old_password_login BEFORE INSERT
		ON switchyard_identity.local_accounts FOR EACH ROW EXECUTE FUNCTION switchyard_identity.test_pause_old_password_login();`)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Rollback(t.Context())
	if _, err := lock.Exec(ctx, "SELECT pg_advisory_xact_lock(38778)"); err != nil {
		t.Fatal(err)
	}
	admissionLock, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer admissionLock.Rollback(t.Context())
	if _, err := admissionLock.Exec(ctx, "SELECT pg_advisory_xact_lock(38779)"); err != nil {
		t.Fatal(err)
	}
	oldLoginJar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	oldLogin := serveTestClient(t, second, pem, oldLoginJar)
	oldLoginPath, oldLoginToken := serveTestLoginFlow(t, ctx, oldLogin)
	oldLoginBody := []byte(testJSON(t, map[string]string{
		"method": "password", "identifier": "local-admin", "password": middle, "csrf_token": oldLoginToken,
	}))
	defer clear(oldLoginBody)
	type outcome struct {
		status int
		err    error
	}
	oldLoginResult := make(chan outcome, 1)
	go func() {
		status, _, err := serveTestExchange(ctx, oldLogin, http.MethodPost, oldLoginPath, oldLoginBody, true)
		oldLoginResult <- outcome{status, err}
	}()
	waitServeTest(t, ctx, nil, func() bool {
		var n int
		err := pool.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()
			AND wait_event_type = 'Lock' AND wait_event = 'advisory' AND query LIKE 'INSERT INTO switchyard_identity.local_accounts%'`).Scan(&n)
		return err == nil && n == 1
	})
	path, token = serveTestFlow(t, ctx, browser, settings)
	submission := payload(latest, token)
	defer clear(submission)
	result := make(chan error, 1)
	go func() {
		_, _, err := serveTestExchange(ctx, browser, http.MethodPost, path, submission, true)
		result <- err
	}()
	waitServeTest(t, ctx, nil, func() bool {
		var n int
		err := pool.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()
			AND wait_event_type = 'Lock' AND wait_event = 'advisory' AND query LIKE 'UPDATE switchyard_identity.local_accounts AS account%'`).Scan(&n)
		return err == nil && n == 1
	})
	if err := firstReplica.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := <-result; err == nil {
		t.Fatal("password request received a response from the killed replica")
	}
	if err := lock.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	checkVersion := func(want int, pending bool) {
		t.Helper()
		var version int
		var awaitingProof bool
		if err := pool.QueryRow(ctx, `SELECT credential_version, pending_password_flow IS NOT NULL
			FROM switchyard_identity.local_accounts WHERE username = 'local-admin'`).Scan(&version, &awaitingProof); err != nil || version != want || awaitingProof != pending {
			t.Fatalf("credential version and pending state: %d, %t, %v", version, awaitingProof, err)
		}
	}
	checkVersion(2, true)
	if status, _ := serveTestRequest(t, ctx, peer, http.MethodGet, readPath, nil, false); status != http.StatusUnauthorized {
		t.Fatalf("protected read during uncertain password outcome returned %d", status)
	}
	recoverPath := strings.Replace(path, settings+"?", settings+"/recover?", 1)
	pendingCookies := jar.Cookies(origin)
	for i := 0; i < 2; i++ {
		if status, _ := serveTestRequest(t, ctx, peer, http.MethodPost, recoverPath, nil, true); status != http.StatusNoContent {
			t.Fatalf("password completion recovery %d returned %d", i+1, status)
		}
		if i == 0 {
			// Restore the initiating cookie to model a retry after losing
			// the successful recovery response and its clearing cookie.
			jar.SetCookies(origin, pendingCookies)
		}
	}
	checkVersion(3, false)
	if err := admissionLock.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if got := <-oldLoginResult; got.err != nil || got.status != http.StatusBadRequest {
		t.Fatalf("Kratos verified the old password before rotation but admission returned %d, %v", got.status, got.err)
	}
	startServeTestReplica(t, ctx, dir, config, first)
	login(browser, middle, http.StatusBadRequest)
	login(browser, latest, http.StatusOK)
	if status, _ := serveTestRequest(t, ctx, peer, http.MethodGet, readPath, nil, false); status != http.StatusOK {
		t.Fatalf("recovered password failed to authenticate: %d", status)
	}
	t.Log("after SIGKILL and a lost change response, the other replica recovered the exact Kratos flow without reapplying it")
	t.Log("an old password verification blocked before activation did not get a session when released after password rotation")
}
