//go:build switchyard_isolated_test && linux

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"switchyard/internal/adapters/etcd"
	"switchyard/internal/adapters/postgres"
	"switchyard/internal/auth/admininit"
)

const retiredPasswordReadPath = "/v1/current-intent?tenantId=tenant-a&resourceId=policy"

type retiredPasswordTest struct {
	identity string
	flow     string
	initial  []byte
	current  []byte
	reset    retiredResetTest
}

type retiredResetTest struct {
	identity  string
	operation string
	initial   []byte
}

func serveTestPrepareRetiredPassword(t *testing.T, ctx context.Context, dir string, config serveConfig, browser *http.Client, relay *serveTestRelay) *retiredPasswordTest {
	t.Helper()
	if relay == nil {
		t.Fatal("original provider relay is unavailable")
	}
	pool, err := pgxpool.New(ctx, config.Postgres.DSN)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	bootstrap, err := postgres.NewBootstrapLedger(pool).ReadBootstrap(ctx)
	if err != nil || !bootstrap.Sealed || bootstrap.IdentityID == "" {
		t.Fatal("missing actual first administrator for credential recovery")
	}
	initial, err := os.ReadFile("/tmp/password")
	if err != nil {
		t.Fatal(err)
	}
	current := serveTestResetPassword(t)
	t.Cleanup(func() { clear(initial); clear(current) })
	writeServeTestFile(t, "/tmp/recovery-password-early", []byte("ready\n"))
	waitServeTest(t, ctx, nil, func() bool { _, err := os.Stat("/tmp/recovery-password-early-restored"); return err == nil })
	change := func(password []byte) (string, int) {
		t.Helper()
		action, token := serveTestFlow(t, ctx, browser, "/self-service/settings")
		path, err := url.ParseRequestURI(action)
		if err != nil || path.Query().Get("flow") == "" {
			t.Fatal("missing exact provider settings identifier")
		}
		body := []byte(testJSON(t, map[string]string{"method": "password", "password": string(password), "csrf_token": token}))
		defer clear(body)
		status, _ := serveTestRequest(t, ctx, browser, http.MethodPost, action, body, true)
		return path.Query().Get("flow"), status
	}
	if _, status := change(current); status != http.StatusNoContent {
		t.Fatalf("known password could not be changed before the sealed backup: %d", status)
	}
	if status := serveTestPasswordLogin(t, ctx, browser, current); status != http.StatusOK {
		t.Fatalf("current password could not establish the session used for the interrupted change: %d", status)
	}
	pem := []byte(config.Ory.CAPEM)
	const originalNative = "127.0.0.1:4433"
	proxy, dropped := serveTestDiscardSettingsWrite(t, originalNative, pem)
	relay.replaceTarget(proxy)
	unknown := serveTestResetPassword(t)
	defer clear(unknown)
	flow, status := change(unknown)
	relay.replaceTarget(originalNative)
	if status != http.StatusServiceUnavailable || dropped.Load() != 1 {
		t.Fatalf("interrupted official change did not reflect one missing upstream result: %d / %d", status, dropped.Load())
	}
	direct := serveTestClient(t, originalNative, pem, nil)
	direct.Jar = browser.Jar
	proofPath := "/self-service/settings/flows?id=" + flow
	var providerStatus int
	waitServeTest(t, ctx, nil, func() bool {
		status, body, err := serveTestExchange(ctx, direct, http.MethodGet, proofPath, nil, false)
		providerStatus = status
		if err == nil && status == http.StatusOK && !bytes.Contains(body, []byte(`"state":"show_form"`)) {
			t.Fatal("the interrupted request unexpectedly left a success record")
		}
		return err == nil && status == http.StatusGone
	})
	var pendingScope string
	var version int
	err = pool.QueryRow(ctx, `SELECT credential_version, pending_password_scope::text FROM switchyard_identity.local_accounts
		WHERE identity_id = $1 AND pending_password_flow = $2`, bootstrap.IdentityID, flow).Scan(&version, &pendingScope)
	if err != nil || version != 2 || pendingScope == "" || providerStatus != http.StatusGone {
		t.Fatal("native expiry did not leave the exact pending account fenced at its current credential version")
	}
	if status, _ := serveTestRequest(t, ctx, browser, http.MethodPost, "/self-service/settings/recover?flow="+flow, nil, true); status != http.StatusServiceUnavailable {
		t.Fatalf("public recovery reported success for an expired flow with no success record: %d", status)
	}
	native, socket, _ := startServeTestKratosOnPort(t, ctx, filepath.Join(dir, "current-reset"), config.Postgres.DSN, 18444,
		testProviderTLS{CA: "/tmp/cert.pem", Certificate: "/tmp/cert.pem", Key: "/tmp/key.pem"}, configureTestRecoveryProvider)
	operator := serveTestRetiredResetConfig(t, dir, "current-reset", config, native, socket)
	if output, err := serveTestRetiredReset(ctx, operator, bootstrap.IdentityID, uuid.NewString(), flow, unknown); err == nil ||
		!bytes.Contains(output, []byte("conflicts")) {
		t.Fatal("the still-active authority allowed replacing its own uncertain native operation")
	}
	t.Log("the original serve reserved the browser change, lost the only native submission, observed real flow expiry and refused same-generation replacement")
	reset := serveTestInterruptRetiredReset(t, ctx, dir, config, pool, native, socket)
	return &retiredPasswordTest{identity: bootstrap.IdentityID, flow: flow, initial: initial, current: current, reset: reset}
}

func serveTestDiscardSettingsWrite(t *testing.T, native string, pem []byte) (string, *atomic.Int32) {
	t.Helper()
	dropped := new(atomic.Int32)
	target, _ := url.Parse("https://" + native)
	upstream := httputil.NewSingleHostReverseProxy(target)
	upstream.Transport = serveTestClient(t, target.Host, pem, nil).Transport
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxy := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/self-service/settings" {
			dropped.Add(1)
			panic(http.ErrAbortHandler)
		}
		upstream.ServeHTTP(w, r)
	})}
	t.Cleanup(func() { _ = proxy.Close() })
	go proxy.ServeTLS(listener, "/tmp/cert.pem", "/tmp/key.pem")
	return listener.Addr().String(), dropped
}

const retiredResetUsername = "reset-fixture"

func serveTestInterruptRetiredReset(t *testing.T, ctx context.Context, dir string, config serveConfig,
	pool *pgxpool.Pool, native, socket string,
) retiredResetTest {
	t.Helper()
	password := serveTestResetPassword(t)
	t.Cleanup(func() { clear(password) })
	body := []byte(testJSON(t, map[string]any{
		"schema_id":   "default",
		"traits":      map[string]string{"username": retiredResetUsername},
		"credentials": map[string]any{"password": map[string]any{"config": map[string]string{"password": string(password)}}},
	}))
	defer clear(body)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://isolated/admin/identities", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	admin := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}
	response, err := (&http.Client{Transport: admin}).Do(request)
	if err != nil {
		t.Fatal("could not create a separate native identity in the disposable realm")
	}
	defer response.Body.Close()
	var created struct{ ID string }
	if response.StatusCode != http.StatusCreated || json.NewDecoder(response.Body).Decode(&created) != nil {
		t.Fatalf("native test identity creation returned %d", response.StatusCode)
	}
	proxy, dropped := serveTestDiscardSettingsWrite(t, native, []byte(config.Ory.CAPEM))
	operator := serveTestRetiredResetConfig(t, dir, "interrupted-reset", config, proxy, socket)
	op := uuid.NewString()
	unknown := serveTestResetPassword(t)
	defer clear(unknown)
	if out, err := serveTestRetiredReset(ctx, operator, created.ID, op, "", unknown); err == nil ||
		!bytes.Contains(out, []byte("account remains closed")) || dropped.Load() != 1 {
		t.Fatal("source reset did not persist an uncertain native write")
	}
	var pending bool
	err = pool.QueryRow(ctx, `SELECT r.phase = 'applying' AND r.session_ciphertext IS NOT NULL
		AND a.pending_password_reset = r.operation_id
		FROM switchyard_identity.local_accounts a JOIN switchyard_identity.local_password_resets r USING (identity_id)
		WHERE a.identity_id = $1 AND r.operation_id = $2`, created.ID, op).Scan(&pending)
	if err != nil || !pending {
		t.Fatal("source reset did not retain its scope and encrypted evidence")
	}
	return retiredResetTest{identity: created.ID, operation: op, initial: password}
}

func serveTestRejectEarlyPasswordBackup(t *testing.T, ctx context.Context, dir string, current recoveryReservationConfig, password *retiredPasswordTest) {
	t.Helper()
	const early = "postgres://localtest@127.0.0.1:15432/identity_old?sslmode=disable"
	old := current.identityCheckpointConfig
	old.ProductDSN, old.KratosDSN = early, early
	file := filepath.Join(dir, "audit-early-credentials.json")
	writeServeTestJSON(t, file, old)
	reply, err := exec.CommandContext(ctx, "/tmp/switchyard", "audit-identity-restore", "--config", file).CombinedOutput()
	if err == nil || !bytes.Contains(reply, []byte(etcd.ErrIdentityCheckpointMismatch.Error())) {
		t.Fatal("the actual audit did not reject the earlier paired identity backup")
	}
	native, _, pem := startServeTestKratosOnPort(t, ctx, filepath.Join(dir, "early-password"), early, 18441,
		testProviderTLS{CA: "/tmp/cert.pem", Certificate: "/tmp/cert.pem", Key: "/tmp/key.pem"}, nil)
	if status := serveTestPasswordLogin(t, ctx, serveTestNewPasswordBrowser(t, native, pem), password.initial); status != http.StatusOK {
		t.Fatalf("the rejected older backup did not actually restore the superseded password: %d", status)
	}
	t.Log("paired identity audit rejected a real earlier PostgreSQL restore whose native Kratos still accepted the superseded password")
}

func serveTestReplaceRetiredPassword(t *testing.T, ctx context.Context, dir string, config serveConfig,
	old *http.Client, native string, ca []byte, providerTLS testProviderTLS, first, second string, password *retiredPasswordTest,
) {
	t.Helper()
	pem, err := os.ReadFile("/tmp/cert.pem")
	if err != nil {
		t.Fatal(err)
	}
	nativeOld := serveTestClient(t, native, ca, nil)
	nativeOld.Jar = old.Jar
	if status, _ := serveTestRequest(t, ctx, nativeOld, http.MethodGet, "/sessions/whoami", nil, false); status != http.StatusOK {
		t.Fatalf("matching restored Kratos did not recognize the previously minted session: %d", status)
	}
	oldOnSuccessor := serveTestClient(t, first, pem, nil)
	oldOnSuccessor.Jar = old.Jar
	if status, _ := serveTestRequest(t, ctx, oldOnSuccessor, http.MethodGet, retiredPasswordReadPath, nil, false); status != http.StatusUnauthorized {
		t.Fatalf("the signed successor accepted the restored old session: %d", status)
	}
	if status := serveTestPasswordLogin(t, ctx, serveTestNewPasswordBrowser(t, second, pem), password.current); status != http.StatusBadRequest {
		t.Fatalf("the pending retired change reopened the account without proof: %d", status)
	}
	recoveryNative, recoverySocket, _ := startServeTestKratosOnPort(t, ctx, filepath.Join(dir, "recovered-reset"), config.Postgres.DSN, 18445,
		providerTLS, configureTestRecoveryProvider)
	operator := serveTestRetiredResetConfig(t, dir, "recovered-reset", config, recoveryNative, recoverySocket)
	replacement := serveTestResetPassword(t)
	defer clear(replacement)
	operation := uuid.NewString()
	for _, retired := range []string{"", uuid.NewString()} {
		if reply, err := serveTestRetiredReset(ctx, operator, password.identity, operation, retired, replacement); err == nil ||
			!bytes.Contains(reply, []byte("conflicts")) {
			t.Fatal("the successor accepted a missing or unrelated prior operation")
		}
	}
	for i := 0; i < 2; i++ {
		if reply, err := serveTestRetiredReset(ctx, operator, password.identity, operation, password.flow, replacement); err != nil ||
			strings.TrimSpace(string(reply)) != operation {
			t.Fatalf("successor could not finish and replay the exact replacement: %v (%s)", err, reply)
		}
	}
	pool, err := pgxpool.New(ctx, config.Postgres.DSN)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	var version int
	var complete bool
	err = pool.QueryRow(ctx, `SELECT a.credential_version,
		a.pending_password_flow IS NULL AND a.pending_password_reset IS NULL
		AND r.phase = 'complete' AND r.session_ciphertext IS NULL
		AND r.retired_operation_id = $3 AND r.retired_authority_scope <> r.authority_scope
		FROM switchyard_identity.local_accounts a JOIN switchyard_identity.local_password_resets r USING (identity_id)
		WHERE a.identity_id = $1 AND r.operation_id = $2`, password.identity, operation, password.flow).Scan(&version, &complete)
	if err != nil || version != 3 || !complete || admininit.VerifySealedSocket(config.BootstrapSocket) != nil {
		t.Fatal("the completed replacement did not preserve its scoped audit and advance the exact account once")
	}
	if status, _ := serveTestRequest(t, ctx, nativeOld, http.MethodGet, "/sessions/whoami", nil, false); status != http.StatusUnauthorized {
		t.Fatalf("native session survived exact replacement on the restored store: %d", status)
	}
	for _, older := range [][]byte{password.current, password.initial} {
		if status := serveTestPasswordLogin(t, ctx, serveTestNewPasswordBrowser(t, second, pem), older); status != http.StatusBadRequest {
			t.Fatalf("a superseded password authenticated on the actual successor: %d", status)
		}
	}
	fresh := serveTestNewPasswordBrowser(t, first, pem)
	if status := serveTestPasswordLogin(t, ctx, fresh, replacement); status != http.StatusOK {
		t.Fatalf("the new password did not authenticate on the actual successor: %d", status)
	}
	peer := serveTestClient(t, second, pem, nil)
	peer.Jar = fresh.Jar
	if status, body := serveTestRequest(t, ctx, peer, http.MethodGet, retiredPasswordReadPath, nil, false); status != http.StatusOK ||
		!bytes.Contains(body, []byte(`"revision":"3"`)) {
		t.Fatalf("the new successor session could not read the authoritative intent across replicas: %d", status)
	}
	t.Log("two official successors stayed closed for the retired incomplete flow, then accepted only the verified replacement credential and retained the previous operation and scope")
	serveTestReplaceRetiredLocalReset(t, ctx, pool, operator, second, pem, password.reset)
}

func serveTestReplaceRetiredLocalReset(t *testing.T, ctx context.Context, pool *pgxpool.Pool, operator, endpoint string,
	pem []byte, predecessor retiredResetTest,
) {
	t.Helper()
	login := func(password []byte, expected int) {
		t.Helper()
		browser := serveTestNewPasswordBrowser(t, endpoint, pem)
		status := serveTestNamedPasswordLogin(t, ctx, browser, retiredResetUsername, password)
		if status != expected {
			t.Fatalf("retired reset account login returned %d, want %d", status, expected)
		}
		if expected == http.StatusOK {
			if status, _ := serveTestRequest(t, ctx, browser, http.MethodGet, retiredPasswordReadPath, nil, false); status != http.StatusForbidden {
				t.Fatalf("a recovered account without a tenant grant obtained access: %d", status)
			}
		}
	}
	login(predecessor.initial, http.StatusBadRequest)
	replacement := serveTestResetPassword(t)
	defer clear(replacement)
	operation := uuid.NewString()
	for i := 0; i < 2; i++ {
		reply, err := serveTestRetiredReset(ctx, operator, predecessor.identity, operation, predecessor.operation, replacement)
		if err != nil || strings.TrimSpace(string(reply)) != operation {
			t.Fatalf("could not reconcile a retired local reset: %v (%s)", err, reply)
		}
	}
	var complete bool
	err := pool.QueryRow(ctx, `SELECT prior.phase = 'cancelled' AND prior.session_ciphertext IS NULL
		AND next.phase = 'complete' AND next.session_ciphertext IS NULL AND next.retired_authority_scope = prior.authority_scope
		AND a.pending_password_flow IS NULL AND a.pending_password_reset IS NULL AND a.credential_version = 2
		FROM switchyard_identity.local_accounts a
		JOIN switchyard_identity.local_password_resets prior ON prior.identity_id = a.identity_id AND prior.operation_id = $2
		JOIN switchyard_identity.local_password_resets next ON next.identity_id = a.identity_id AND next.operation_id = $3
		WHERE a.identity_id = $1 AND next.retired_operation_id = prior.operation_id`, predecessor.identity, predecessor.operation, operation).Scan(&complete)
	if err != nil || !complete {
		t.Fatal("retiring a native reset did not clear the old encrypted credential and retain its history")
	}
	login(predecessor.initial, http.StatusBadRequest)
	login(replacement, http.StatusOK)
	t.Log("the successor also replaced a retired local reset, erased its obsolete session ciphertext and preserved the account's lack of tenant authorization")
}

func serveTestRetiredResetConfig(t *testing.T, dir, label string, config serveConfig, native, socket string) string {
	t.Helper()
	var key [32]byte
	rand.Read(key[:])
	defer clear(key[:])
	keyFile := filepath.Join(dir, label+".key")
	writeServeTestFile(t, keyFile, key[:])
	operator := filepath.Join(dir, label+".json")
	writeServeTestJSON(t, operator, resetAccountConfig{
		accountOperatorConfig: accountOperatorConfig{Intent: config.ETCD, Recovery: config.Recovery, PostgresDSN: config.Postgres.DSN,
			BootstrapSocket: config.BootstrapSocket, PrincipalBinding: config.Ory.PrincipalBinding},
		ResetKeyFile: keyFile, RecoverySocket: socket, KratosPublicURL: "https://" + native,
		KratosCAPEM: config.Ory.CAPEM, BrowserOrigin: config.BrowserOrigin,
	})
	return operator
}

func serveTestRetiredReset(ctx context.Context, operator, identity, operation, retired string, password []byte) ([]byte, error) {
	args := []string{"reset-account-password", "--config", operator, "--identity", identity, "--operation", operation}
	if retired != "" {
		args = append(args, "--replace-retired", retired)
	}
	command := exec.CommandContext(ctx, "/tmp/switchyard", args...)
	command.Stdin = bytes.NewReader(password)
	return command.CombinedOutput()
}

func serveTestResetPassword(t *testing.T) []byte {
	t.Helper()
	var secret [30]byte
	rand.Read(secret[:])
	defer clear(secret[:])
	return []byte(base64.RawURLEncoding.EncodeToString(secret[:]))
}

func serveTestNewPasswordBrowser(t *testing.T, address string, pem []byte) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return serveTestClient(t, address, pem, jar)
}

func serveTestPasswordLogin(t *testing.T, ctx context.Context, browser *http.Client, password []byte) int {
	t.Helper()
	return serveTestNamedPasswordLogin(t, ctx, browser, "local-admin", password)
}

func serveTestNamedPasswordLogin(t *testing.T, ctx context.Context, browser *http.Client, username string, password []byte) int {
	t.Helper()
	action, token := serveTestLoginFlow(t, ctx, browser)
	payload := []byte(testJSON(t, map[string]string{"method": "password", "identifier": username, "password": string(password), "csrf_token": token}))
	defer clear(payload)
	status, _ := serveTestRequest(t, ctx, browser, http.MethodPost, action, payload, true)
	return status
}
