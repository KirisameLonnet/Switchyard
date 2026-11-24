package oryauth

import (
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-kratos/kratos/v2/transport"
	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"switchyard/internal/service/inventory"
)

const cookieName = "ory_kratos_session"
const cookieValue = "local-test-cookie=="
const sessionID = "d2a7a931-6e1d-4f41-8d02-123456789abc"
const identityID = "c1a7a931-6e1d-4f41-8d02-123456789abc"

func responseJSON() string {
	return fmt.Sprintf(`{"id":%q,"active":true,"expires_at":%q,"authenticator_assurance_level":"aal1","identity":{"id":%q,"state":"active","schema_id":"default","schema_url":"https://schema.invalid/default","traits":{}}}`, sessionID, time.Now().Add(time.Hour).UTC().Format(time.RFC3339), identityID)
}

type localOry struct {
	server    *httptest.Server
	mu        sync.Mutex
	body      string
	status    int
	header    http.Header
	calls     int
	requestOK bool
}

func startOry(t *testing.T, status int, body string) *localOry {
	t.Helper()
	f := &localOry{status: status, body: body, header: make(http.Header)}
	f.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.calls++
		f.requestOK = r.Method == http.MethodGet && r.URL.Path == "/sessions/whoami" && r.URL.RawQuery == "" && len(r.Header.Values("Cookie")) == 1 && r.Header.Get("Cookie") == cookieName+"="+cookieValue && r.Header.Get("Authorization") == "" && r.Header.Get("X-Session-Token") == ""
		for k, v := range f.header {
			w.Header()[k] = append([]string(nil), v...)
		}
		if w.Header().Get("Content-Type") == "" {
			w.Header().Set("Content-Type", "application/json")
		}
		w.WriteHeader(f.status)
		_, _ = io.WriteString(w, f.body)
	}))
	f.server.Config.ErrorLog = log.New(io.Discard, "", 0)
	host, _, err := net.SplitHostPort(f.server.Listener.Addr().String())
	if err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		f.server.Close()
		t.Fatal("test listener not loopback")
	}
	f.server.StartTLS()
	t.Cleanup(f.server.Close)
	return f
}
func (f *localOry) observed() (int, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls, f.requestOK
}
func testAuthenticator(t *testing.T, f *localOry, trust bool) *Authenticator {
	t.Helper()
	roots := x509.NewCertPool()
	if trust {
		roots.AddCert(f.server.Certificate())
	}
	a, err := newLoopback(f.server.URL, cookieName, "local-installation-id", roots)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.client.GetConfig().HTTPClient.CloseIdleConnections)
	return a
}

type outcome struct {
	p   inventory.Principal
	err error
}

func callAuth(t *testing.T, a *Authenticator, cookieHeaders []string, extra map[string]string) outcome {
	t.Helper()
	server := khttp.NewServer()
	results := make(chan outcome, 1)
	server.HandleFunc("/identity", func(w http.ResponseWriter, r *http.Request) {
		p, err := a.Authenticate(r.Context())
		results <- outcome{p, err}
		w.WriteHeader(http.StatusNoContent)
	})
	app := httptest.NewTLSServer(server)
	defer app.Close()
	req, err := http.NewRequest(http.MethodGet, app.URL+"/identity?tenant=attacker", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range cookieHeaders {
		req.Header.Add("Cookie", v)
	}
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	res, err := app.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	return <-results
}

func TestLocalWhoamiRealSDK(t *testing.T) {
	f := startOry(t, http.StatusOK, responseJSON())
	a := testAuthenticator(t, f, true)
	got := callAuth(t, a, []string{"unrelated=private; " + cookieName + "=" + cookieValue}, map[string]string{"Authorization": "Bearer ignored", "X-Session-Token": "ignored"})
	if got.err != nil || got.p.ID != principal("local-installation-id", identityID) {
		t.Fatalf("identity rejected: %v", got.err)
	}
	if count, ok := f.observed(); count != 1 || !ok {
		t.Fatal("SDK request was not exactly scoped")
	}
	if len(got.p.ID) > 256 || strings.Contains(got.p.ID, identityID) || strings.Contains(got.p.ID, cookieValue) {
		t.Fatal("principal leaked raw identity or cookie")
	}
}

func TestWhoamiRejectsRemoteFailuresAndMalformedJSON(t *testing.T) {
	valid := responseJSON()
	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{"401", 401, `{"error":{"id":"session_inactive"}}`},
		{"403", 403, `{"error":{"id":"session_aal2_required"}}`},
		{"500", 500, `{"error":"secret"}`},
		{"redirect", 307, valid},
		{"inactive", 200, strings.Replace(valid, `"active":true`, `"active":false`, 1)},
		{"inactive identity", 200, strings.Replace(valid, `"state":"active"`, `"state":"inactive"`, 1)},
		{"missing active", 200, strings.Replace(valid, `"active":true,`, ``, 1)},
		{"missing state", 200, strings.Replace(valid, `"state":"active",`, ``, 1)},
		{"duplicate", 200, strings.Replace(valid, `"active":true`, `"active":true,"active":false`, 1)},
		{"case alias", 200, strings.Replace(valid, `"active":true`, `"active":true,"ACTIVE":false`, 1)},
		{"nested alias", 200, strings.Replace(valid, `"state":"active"`, `"state":"active","STATE":"inactive"`, 1)},
		{"unicode", 200, strings.Replace(valid, `"schema_id":"default"`, `"schema_id":"\ud800"`, 1)},
		{"invalid utf8", 200, strings.Replace(valid, `"schema_id":"default"`, "\"schema_id\":\"\xff\"", 1)},
		{"bad uuid", 200, strings.Replace(valid, identityID, "not-an-id", 1)},
		{"missing aal", 200, strings.Replace(valid, `"authenticator_assurance_level":"aal1",`, ``, 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := startOry(t, tc.status, tc.body)
			if tc.status == 307 {
				f.header.Set("Location", "https://127.0.0.1:1/dont-follow")
			}
			got := callAuth(t, testAuthenticator(t, f, true), []string{cookieName + "=" + cookieValue}, nil)
			if got.err != ErrUnavailable || got.p != (inventory.Principal{}) {
				t.Fatalf("bad response accepted: %v", got.err)
			}
			if count, _ := f.observed(); count != 1 {
				t.Fatalf("unexpected requests: %d", count)
			}
		})
	}
}

func TestCookieAndTLSFailClosed(t *testing.T) {
	f := startOry(t, 200, responseJSON())
	a := testAuthenticator(t, f, true)
	for _, headers := range [][]string{nil, {"other=value"}, {cookieName + "="}, {cookieName + "=\"" + cookieValue + "\""}, {cookieName + "=" + cookieValue, cookieName + "=" + cookieValue}, {cookieName + "=" + cookieValue + "; bad"}, {strings.Repeat("x", maxCookieBytes+1)}} {
		got := callAuth(t, a, headers, nil)
		if got.err != inventory.ErrUnauthenticated || got.p != (inventory.Principal{}) {
			t.Fatalf("invalid cookie accepted: %v", got.err)
		}
	}
	if count, _ := f.observed(); count != 0 {
		t.Fatal("invalid cookie contacted Ory")
	}
	untrusted := testAuthenticator(t, f, false)
	got := callAuth(t, untrusted, []string{cookieName + "=" + cookieValue}, nil)
	if got.err != ErrUnavailable || got.p != (inventory.Principal{}) {
		t.Fatal("untrusted TLS accepted")
	}
	if count, _ := f.observed(); count != 0 {
		t.Fatal("untrusted TLS reached handler")
	}
}

type fakeTransport struct{ kind transport.Kind }

func (f fakeTransport) Kind() transport.Kind          { return f.kind }
func (fakeTransport) Endpoint() string                { return "" }
func (fakeTransport) Operation() string               { return "" }
func (fakeTransport) RequestHeader() transport.Header { return nil }
func (fakeTransport) ReplyHeader() transport.Header   { return nil }
func TestRestrictedConstructorAndContexts(t *testing.T) {
	if a, err := NewProduction("https://example.com:443", cookieName, "ns", x509.NewCertPool()); a != nil || err != ErrUnavailable {
		t.Fatal("non-loopback endpoint accepted")
	}
	f := startOry(t, 200, responseJSON())
	for _, endpoint := range []string{"http://127.0.0.1:1234", "https://example.com:443", "https://127.0.0.1:1234/path", "https://127.0.0.1:1234?x=y", "https://user@127.0.0.1:1234"} {
		if _, err := newLoopback(endpoint, cookieName, "ns", x509.NewCertPool()); err == nil {
			t.Fatal("unsupported endpoint accepted")
		}
	}
	a := testAuthenticator(t, f, true)
	for _, ctx := range []context.Context{context.Background(), transport.NewServerContext(context.Background(), fakeTransport{transport.KindGRPC}), transport.NewServerContext(context.Background(), fakeTransport{transport.KindHTTP}), transport.NewServerContext(context.Background(), &khttp.Transport{})} {
		if p, err := a.Authenticate(ctx); err != inventory.ErrUnauthenticated || p != (inventory.Principal{}) {
			t.Fatal("forged context accepted")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := a.Authenticate(ctx); err != context.Canceled {
		t.Fatal("canceled context ignored")
	}
	if count, _ := f.observed(); count != 0 {
		t.Fatal("forged request contacted Ory")
	}
	if principal("ab", "c") == principal("a", "bc") || principal("ns", "id") == principal("other", "id") {
		t.Fatal("ambiguous principal mapping")
	}
}

func TestConcurrentAndOverload(t *testing.T) {
	f := startOry(t, 200, responseJSON())
	a := testAuthenticator(t, f, true)
	var failed atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got := callAuth(t, a, []string{cookieName + "=" + cookieValue}, nil)
			if got.err != nil {
				failed.Add(1)
			}
		}()
	}
	wg.Wait()
	if failed.Load() != 0 {
		t.Fatal("concurrent valid requests failed")
	}
	for i := 0; i < maxConcurrent; i++ {
		a.slots <- struct{}{}
	}
	got := callAuth(t, a, []string{cookieName + "=" + cookieValue}, nil)
	if got.err != ErrUnavailable {
		t.Fatal("overload was accepted")
	}
	for i := 0; i < maxConcurrent; i++ {
		<-a.slots
	}
}

func TestDownstreamCancellationFailsClosed(t *testing.T) {
	started := make(chan struct{})
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	host, _, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		server.Close()
		t.Fatal("test listener not loopback")
	}
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	a, err := newLoopback(server.URL, cookieName, "local-installation-id", roots)
	if err != nil {
		t.Fatal(err)
	}
	defer a.client.GetConfig().HTTPClient.CloseIdleConnections()
	app := khttp.NewServer()
	var result outcome
	app.HandleFunc("/identity", func(w http.ResponseWriter, r *http.Request) {
		result.p, result.err = a.Authenticate(r.Context())
		w.WriteHeader(204)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	req := httptest.NewRequest(http.MethodGet, "https://app.test/identity", nil).WithContext(ctx)
	req.AddCookie(&http.Cookie{Name: cookieName, Value: cookieValue})
	app.ServeHTTP(httptest.NewRecorder(), req)
	select {
	case <-started:
	default:
		t.Fatal("local Ory was not contacted")
	}
	if result.p != (inventory.Principal{}) || result.err != context.DeadlineExceeded {
		t.Fatalf("deadline did not fail closed: %v", result.err)
	}
}
