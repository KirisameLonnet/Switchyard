//go:build switchyard_isolated_test

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"switchyard/internal/adapters/postgres"
	"switchyard/internal/auth/admininit"
)

const (
	isolatedBootstrapSocket = "/tmp/kratos-bootstrap/admin.sock"
	isolatedBootstrapDSN    = "postgres://localtest@127.0.0.1:5432/localtest?sslmode=disable"
)

func TestIsolatedAdminBootstrap(t *testing.T) {
	if os.Getenv("SWITCHYARD_BOOTSTRAP_ISOLATED") != "1" {
		t.Skip("requires the disposable Kratos and PostgreSQL containers")
	}
	interfaces, err := net.Interfaces()
	if err != nil || len(interfaces) != 1 || interfaces[0].Flags&net.FlagLoopback == 0 || os.Geteuid() != 10000 {
		t.Fatal("unexpected bootstrap test isolation")
	}
	pidOne, err := os.ReadFile("/proc/1/comm")
	if err != nil || strings.TrimSpace(string(pidOne)) != "kratos" {
		t.Fatal("bootstrap test must run inside the Kratos container")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	waitForBootstrapSocket(t, ctx)
	pool, err := pgxpool.New(ctx, isolatedBootstrapDSN)
	if err != nil {
		t.Fatal("cannot open isolated database")
	}
	defer pool.Close()
	ledger := postgres.NewBootstrapLedger(pool)
	if initial, err := ledger.ReadBootstrap(ctx); err != nil || initial.OperationID != "" {
		t.Fatalf("bootstrap ledger did not start empty: %v", err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "request.key")
	var key [32]byte
	rand.Read(key[:])
	if err := os.WriteFile(keyPath, key[:], 0600); err != nil {
		t.Fatal(err)
	}
	password, err := os.ReadFile("/tmp/password")
	if err != nil {
		t.Fatal(err)
	}
	config := func(name, socket string) string {
		t.Helper()
		file := filepath.Join(dir, name+".json")
		data, err := json.Marshal(bootstrapConfig{AdminSocket: socket, PostgresDSN: isolatedBootstrapDSN, RequestKeyFile: keyPath})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, data, 0600); err != nil {
			t.Fatal(err)
		}
		return file
	}
	command := func(file, username string, secret []byte) *exec.Cmd {
		cmd := exec.CommandContext(ctx, "/tmp/switchyard", "init-admin", "--config", file, "--username", username)
		cmd.Stdin = bytes.NewReader(secret)
		return cmd
	}
	reached := make(chan struct{}, 2)
	sendPosts := make(chan struct{})
	lost := make(chan int, 2)
	releaseResponses := make(chan struct{})
	for i := 0; i < 2; i++ {
		path := filepath.Join(dir, string(rune('a'+i))+".sock")
		startBootstrapFaultProxy(t, path, reached, sendPosts, lost, releaseResponses)
	}
	first := command(config("a", filepath.Join(dir, "a.sock")), "local-admin", password)
	second := command(config("b", filepath.Join(dir, "b.sock")), "local-admin", password)
	exits := make(chan error, 2)
	for _, cmd := range []*exec.Cmd{first, second} {
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = cmd.Process.Kill() }()
		go func() { exits <- cmd.Wait() }()
	}
	receive := func() {
		t.Helper()
		select {
		case <-reached:
		case err := <-exits:
			if st, stateErr := ledger.ReadBootstrap(ctx); stateErr == nil {
				t.Logf("before exit, reservation present=%t", st.OperationID != "")
			}
			t.Fatalf("initializer exited before reaching Kratos: %v", err)
		case <-ctx.Done():
			t.Fatal("parallel bootstrap processes did not reach both real create calls")
		}
	}
	receive()
	receive()
	pending, err := ledger.ReadBootstrap(ctx)
	if err != nil || pending.OperationID == "" || pending.IdentityID != "" || pending.Sealed {
		t.Fatal("bootstrap operation did not persist before reaching Kratos")
	}
	direct := config("direct", isolatedBootstrapSocket)
	if err := command(direct, "other-admin", password).Run(); err == nil {
		t.Fatal("another username displaced the reserved operation")
	}
	close(sendPosts)
	var statuses []int
	for i := 0; i < 2; i++ {
		select {
		case status := <-lost:
			statuses = append(statuses, status)
		case err := <-exits:
			t.Fatalf("initializer exited before receiving the injected fault: %v", err)
		case <-ctx.Done():
			t.Fatal("did not receive the responses from real Kratos")
		}
	}
	slices.Sort(statuses)
	if !slices.Equal(statuses, []int{http.StatusCreated, http.StatusConflict}) {
		t.Fatalf("expected one creation and one conflict, got %v", statuses)
	}
	if err := first.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := <-exits; err == nil || err.Error() != "signal: killed" {
		t.Fatalf("initializer did not report the injected process crash: %v", err)
	}
	close(releaseResponses)
	if err := <-exits; err == nil {
		t.Fatal("initializer reported success after losing the create and verification responses")
	}
	t.Log("two processes reached Kratos; create returned 201 and 409, then one process was killed and the other lost its response")
	if after, err := ledger.ReadBootstrap(ctx); err != nil || after != pending {
		t.Fatal("pending operation changed while callers could not observe the result")
	}
	var identity string
	if err := pool.QueryRow(ctx, "SELECT id::text FROM identities WHERE external_id='switchyard:first-administrator:v1'").Scan(&identity); err != nil || identity == "" {
		t.Fatal("Kratos did not persist the bootstrapped identity")
	}
	output, err := command(direct, "local-admin", password).Output()
	if err != nil || strings.TrimSpace(string(output)) != identity {
		t.Fatalf("restart did not reconcile the same identity: %v", err)
	}
	t.Log("fresh process reconciled the committed identity and sealed the Unix admin listener")
	state, err := ledger.ReadBootstrap(ctx)
	if err != nil || state.OperationID != pending.OperationID || state.IdentityID != identity || !state.Sealed {
		t.Fatal("bootstrap completion and seal were not persisted")
	}
	if err := admininit.VerifySealedSocket(isolatedBootstrapSocket); err != nil {
		t.Fatal("Kratos bootstrap socket remained accessible")
	}
	if err := command(direct, "local-admin", password).Run(); err == nil {
		t.Fatal("initialization accepted a new attempt after completion")
	}
	runSeal := exec.CommandContext(ctx, "/tmp/switchyard", "init-admin", "--config", direct, "--seal")
	if err := runSeal.Run(); err != nil {
		t.Fatal("sealing an already completed initialization is not retryable")
	}
	var count int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM identities").Scan(&count); err != nil || count != 1 {
		t.Fatalf("want one stored Kratos identity, got %d, %v", count, err)
	}
}

func waitForBootstrapSocket(t *testing.T, ctx context.Context) {
	t.Helper()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.NewTimer(8 * time.Second)
	defer deadline.Stop()
	for {
		conn, err := (&net.Dialer{}).DialContext(ctx, "unix", isolatedBootstrapSocket)
		if err == nil {
			_ = conn.Close()
			return
		}
		select {
		case <-ticker.C:
		case <-deadline.C:
			t.Fatalf("Kratos Unix socket did not become ready: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
}

func startBootstrapFaultProxy(t *testing.T, socket string, reached chan<- struct{}, send <-chan struct{}, lost chan<- int, release <-chan struct{}) {
	t.Helper()
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(socket, 0600); err != nil {
		_ = listener.Close()
		t.Fatal(err)
	}
	target := &url.URL{Scheme: "http", Host: "kratos-bootstrap"}
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.Transport = &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", isolatedBootstrapSocket)
		},
	}
	proxy.ModifyResponse = func(res *http.Response) error {
		if res.Request.Method == http.MethodPost {
			lost <- res.StatusCode
			<-release
			return errors.New("injected loss of committed response")
		}
		t.Logf("Kratos read status=%d content type=%s pagination=%t", res.StatusCode, res.Header.Get("Content-Type"), res.Header.Get("Link") != "")
		return nil
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, _ error) {
		conn, _, err := http.NewResponseController(w).Hijack()
		if err == nil {
			_ = conn.Close()
		}
	}
	server := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			reached <- struct{}{}
			select {
			case <-send:
			case <-r.Context().Done():
				return
			}
		} else {
			select {
			case <-send:
				http.Error(w, "injected loss of verification connection", http.StatusServiceUnavailable)
				return
			default:
			}
		}
		proxy.ServeHTTP(w, r)
	})}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
}
