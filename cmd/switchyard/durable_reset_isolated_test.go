//go:build switchyard_isolated_test && linux

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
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

	"switchyard/internal/auth/admininit"
)

func serveTestDurableReset(t *testing.T, ctx context.Context, dir string, config serveConfig, pem []byte,
	identity string, original []byte, readPath string, browser, peer *http.Client,
) {
	t.Helper()
	native, socket := serveTestRecoveryProvider(t, ctx, dir)
	proxy, lost, mutations := serveTestResetResponseLoss(t, ctx, native, pem)
	key := make([]byte, 32)
	rand.Read(key)
	defer clear(key)
	keyFile := filepath.Join(dir, "local-reset.key")
	writeServeTestFile(t, keyFile, key)
	operator := filepath.Join(dir, "reset-operator.json")
	operatorConfig := resetAccountConfig{
		accountOperatorConfig: accountOperatorConfig{Intent: config.ETCD, Recovery: config.Recovery, PostgresDSN: config.Postgres.DSN,
			BootstrapSocket: config.BootstrapSocket, PrincipalBinding: config.Ory.PrincipalBinding},
		ResetKeyFile: keyFile, RecoverySocket: socket, KratosPublicURL: proxy,
		KratosCAPEM: config.Ory.CAPEM, BrowserOrigin: config.BrowserOrigin,
	}
	writeServeTestJSON(t, operator, operatorConfig)
	operation := uuid.NewString()
	secret := make([]byte, 30)
	rand.Read(secret)
	defer clear(secret)
	password := []byte(base64.RawURLEncoding.EncodeToString(secret))
	defer clear(password)
	reset := func(path, id, op string, password []byte) *exec.Cmd {
		command := exec.CommandContext(ctx, "/tmp/switchyard", "reset-account-password", "--config", path, "--identity", id, "--operation", op)
		command.Stdin = bytes.NewReader(password)
		return command
	}
	reject := func(path, id, op string, password []byte, message string) {
		t.Helper()
		output, err := reset(path, id, op, password).CombinedOutput()
		if err == nil || message != "" && !bytes.Contains(output, []byte(message)) {
			t.Fatalf("local reset did not fail with the expected category %q", message)
		}
	}
	closed := func() {
		t.Helper()
		for _, client := range []*http.Client{browser, peer} {
			status, _ := serveTestRequest(t, ctx, client, http.MethodGet, readPath, nil, false)
			if status != http.StatusUnauthorized && status != http.StatusServiceUnavailable {
				t.Fatalf("a replica accepted the old session while the account was closed: %d", status)
			}
		}
	}
	login := func(address string, password []byte, want int) *http.Client {
		t.Helper()
		jar, err := cookiejar.New(nil)
		if err != nil {
			t.Fatal(err)
		}
		client := serveTestClient(t, address, pem, jar)
		action, token := serveTestLoginFlow(t, ctx, client)
		payload := []byte(testJSON(t, map[string]string{
			"method": "password", "identifier": "local-admin", "password": string(password), "csrf_token": token,
		}))
		defer clear(payload)
		if status, _ := serveTestRequest(t, ctx, client, http.MethodPost, action, payload, true); status != want {
			t.Fatalf("actual login with tested credential returned %d, want %d", status, want)
		}
		return client
	}

	reject(operator, uuid.NewString(), uuid.NewString(), password, "native credential recovery is unavailable")
	if err := os.Chmod(socket, 0666); err != nil {
		t.Fatal(err)
	}
	reject(operator, identity, operation, password, "native credential recovery is unavailable")
	if err := os.Chmod(socket, 0600); err != nil {
		t.Fatal(err)
	}
	staleConfig := operatorConfig
	staleConfig.Recovery.Epoch = "retired-epoch"
	stalePath := filepath.Join(dir, "stale-reset-operator.json")
	writeServeTestJSON(t, stalePath, staleConfig)
	reject(stalePath, identity, operation, password, "recovery authority")

	pool, err := pgxpool.New(ctx, config.Postgres.DSN)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	state := func(version int64, phase string, holdsSecret, closed bool) {
		t.Helper()
		var actualVersion int64
		var actualPhase string
		var actualSecret, pending, legacyClosed bool
		err := pool.QueryRow(ctx, `SELECT a.credential_version, COALESCE(r.phase, ''),
			COALESCE(r.session_ciphertext IS NOT NULL, false), a.pending_password_reset IS NOT NULL, a.pending_password_flow IS NOT NULL
			FROM switchyard_identity.local_accounts a
			LEFT JOIN switchyard_identity.local_password_resets r ON r.identity_id = a.identity_id AND r.operation_id = $2
			WHERE a.identity_id = $1`, identity, operation).Scan(&actualVersion, &actualPhase, &actualSecret, &pending, &legacyClosed)
		if err != nil || actualVersion != version || actualPhase != phase || actualSecret != holdsSecret || pending != closed || legacyClosed != closed {
			t.Fatalf("unexpected persisted reset state: version=%d phase=%q encrypted=%t pending=%t err=%v",
				actualVersion, actualPhase, actualSecret, pending, err)
		}
	}
	state(1, "", false, false)
	first := reset(operator, identity, operation, password)
	if err := first.Start(); err != nil {
		t.Fatal(err)
	}
	defer first.Process.Kill()
	finished := make(chan error, 1)
	go func() { finished <- first.Wait() }()
	select {
	case <-lost:
	case <-ctx.Done():
		t.Fatal("actual native settings never applied")
	case err := <-finished:
		t.Fatalf("official reset exited before native mutation: %v", err)
	}
	state(1, "applying", true, true)
	closed()
	reject(operator, identity, uuid.NewString(), password, "conflicts")
	if err := first.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := <-finished; err == nil {
		t.Fatal("the killed reset unexpectedly reported a successful native response")
	}
	reject(operator, identity, operation, original, "conflicts")
	state(1, "applying", true, true)

	const stopBeforeComplete = 38781
	_, err = pool.Exec(ctx, `CREATE FUNCTION switchyard_identity.test_pause_reset() RETURNS trigger LANGUAGE plpgsql AS $$
	BEGIN
	    IF NEW.phase = 'complete' THEN PERFORM pg_advisory_xact_lock(38781); END IF;
	    RETURN NEW;
	END $$;
	CREATE TRIGGER test_pause_reset BEFORE UPDATE ON switchyard_identity.local_password_resets
	FOR EACH ROW EXECUTE FUNCTION switchyard_identity.test_pause_reset();`)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Rollback(t.Context())
	if _, err := lock.Exec(ctx, "SELECT pg_advisory_xact_lock($1::bigint)", stopBeforeComplete); err != nil {
		t.Fatal(err)
	}
	second := reset(operator, identity, operation, password)
	if err := second.Start(); err != nil {
		t.Fatal(err)
	}
	defer second.Process.Kill()
	waitServeTest(t, ctx, nil, func() bool {
		var count int
		err := pool.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()
			AND wait_event_type = 'Lock' AND wait_event = 'advisory'
			AND query LIKE 'UPDATE switchyard_identity.local_password_resets SET phase%'`).Scan(&count)
		return err == nil && count == 1
	})
	state(1, "applied", true, true)
	direct := serveTestClient(t, native, pem, nil)
	direct.Jar = browser.Jar
	if status, _ := serveTestRequest(t, ctx, direct, http.MethodGet, "/sessions/whoami", nil, false); status != http.StatusUnauthorized {
		t.Fatalf("old cookie remained valid at the actual provider after reset revocation: %d", status)
	}
	if err := second.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := second.Wait(); err == nil {
		t.Fatal("the killed finalization unexpectedly succeeded")
	}
	if err := lock.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	closed()
	state(1, "applied", true, true)
	for i := 0; i < 2; i++ {
		out, err := reset(operator, identity, operation, password).Output()
		if err != nil || strings.TrimSpace(string(out)) != operation {
			t.Fatalf("exact official password reset retry %d did not converge: %v", i+1, err)
		}
	}
	if mutations.Load() != 1 {
		t.Fatalf("the product sent %d native password mutations across definitively interrupted retries", mutations.Load())
	}
	state(2, "complete", false, false)
	closed()
	login("127.0.0.1:8443", original, http.StatusBadRequest)
	fresh := login("127.0.0.1:8444", password, http.StatusOK)
	freshPeer := serveTestClient(t, "127.0.0.1:8443", pem, nil)
	freshPeer.Jar = fresh.Jar
	if status, _ := serveTestRequest(t, ctx, freshPeer, http.MethodGet, readPath, nil, false); status != http.StatusOK {
		t.Fatalf("the replacement credential could not read current intent across replicas: %d", status)
	}
	if admininit.VerifySealedSocket(config.BootstrapSocket) != nil {
		t.Fatal("the command reopened the bootstrap socket")
	}
	t.Log("the official local reset remained closed on both replicas after SIGKILL following the native write and native revocation, then replayed once with the new password")
	operation = uuid.NewString()
	for i := 0; i < 2; i++ {
		reject(operator, identity, operation, password, "native password policy rejected the replacement")
	}
	state(3, "failed", false, false)
	if mutations.Load() != 2 {
		t.Fatal("exact retry of a definitive provider rejection sent a second password mutation")
	}
	valid := login("127.0.0.1:8443", password, http.StatusOK)
	if status, _ := serveTestRequest(t, ctx, valid, http.MethodGet, readPath, nil, false); status != http.StatusOK {
		t.Fatalf("provider policy rejection left the unchanged credential unavailable: %d", status)
	}
	t.Log("the actual native policy rejected the unchanged replacement; the product recorded the rejection once and reopened login after revocation")
}

func serveTestResetResponseLoss(t *testing.T, ctx context.Context, native string, pem []byte) (string, <-chan struct{}, *atomic.Int32) {
	t.Helper()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		t.Fatal("test provider root")
	}
	target, err := url.Parse("https://" + native)
	if err != nil {
		t.Fatal(err)
	}
	upstream := httputil.NewSingleHostReverseProxy(target)
	upstream.Transport = &http.Transport{
		Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
	}
	lost := make(chan struct{})
	mutations := new(atomic.Int32)
	upstream.ModifyResponse = func(response *http.Response) error {
		if response.Request.Method == http.MethodPost && response.Request.URL.Path == "/self-service/settings" {
			if mutations.Add(1) == 1 && response.StatusCode == http.StatusOK {
				close(lost)
				select {
				case <-response.Request.Context().Done():
				case <-ctx.Done():
				}
				return errors.New("isolated native response discarded")
			}
		}
		return nil
	}
	upstream.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, _ error) {
		http.Error(w, "Isolated response unavailable", http.StatusBadGateway)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: upstream}
	t.Cleanup(func() { _ = server.Close() })
	go server.ServeTLS(listener, "/tmp/cert.pem", "/tmp/key.pem")
	return "https://" + listener.Addr().String(), lost, mutations
}
