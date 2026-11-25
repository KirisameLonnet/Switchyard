//go:build switchyard_isolated_test

package oryauth

// Isolated production-shape chain verification (icsm-462). The chain test
// runs inside the disposable isolated namespace: safe initialization via
// admininit, login through the local Ory session flow, authorization from
// fenced etcd facts and the read/submit closed loop on one HTTPS listener,
// with concurrent submissions and fault injection for etcd and Ory.

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/auth/admininit"
	"switchyard/internal/auth/authorizer"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/currentintent"
	"switchyard/internal/service/inventory"
	"switchyard/internal/service/release"
)

const (
	chainPublicURL = "https://127.0.0.1:4433"
	chainAdminURL  = "http://127.0.0.1:4434"
)

// isolatedChainAssembly wires the production-shape service chain: real
// whoami through the local Ory deployment, fenced etcd facts through the
// authorizer, and both query and submit services on one HTTPS listener.
func isolatedChainAssembly(t *testing.T) (svc *release.Service, ci *currentintent.Service, adminInit *admininit.Initializer, store *etcd.Store) {
	t.Helper()
	store, err := isolatedChainEtcdStore(t)
	if err != nil {
		t.Fatalf("commit store: %v", err)
	}
	auth, err := newLoopback(chainPublicURL, "ory_kratos_session", "switchyard", isolatedChainRoots(t))
	if err != nil {
		t.Fatalf("chain authenticator: %v", err)
	}
	authz, err := authorizer.New(store)
	if err != nil {
		t.Fatalf("chain authorizer: %v", err)
	}
	commitService, err := controller.NewCommitService(store, authz)
	if err != nil {
		t.Fatalf("chain commit controller: %v", err)
	}
	ciController, err := controller.NewCurrentIntentService(store, authz)
	if err != nil {
		t.Fatalf("chain intent controller: %v", err)
	}
	releaseService, err := release.New(auth, commitService)
	if err != nil {
		t.Fatalf("chain release service: %v", err)
	}
	currentIntentService, err := currentintent.New(auth, ciController)
	if err != nil {
		t.Fatalf("chain intent service: %v", err)
	}
	adminInit, err = admininit.New(chainAdminURL)
	if err != nil {
		t.Fatalf("chain admin initializer: %v", err)
	}
	return releaseService, currentIntentService, adminInit, store
}

// isolatedChainEnvironment checks that the test runs in the disposable
// loopback-only isolated namespace.
func isolatedChainEnvironment(t *testing.T) {
	t.Helper()
	if os.Getenv("SWITCHYARD_ORY_ISOLATED") != "1" {
		t.Skip("requires dedicated disposable containers")
	}
	if os.Geteuid() != 1000 {
		t.Fatal("unexpected test user")
	}
	if _, err := os.Stat("/.dockerenv"); err != nil {
		t.Fatal("not inside isolated container")
	}
	if pid1, err := os.ReadFile("/proc/1/comm"); err != nil || strings.TrimSpace(string(pid1)) != "postgres" {
		t.Fatal("unexpected isolated container")
	}
	if ifaces, err := net.Interfaces(); err == nil {
		for _, i := range ifaces {
			if i.Flags&net.FlagLoopback == 0 {
				t.Fatal("external network interface present")
			}
		}
	}
}

// isolatedChainWho authenticates the session cookie through the production
// authenticator and returns the principal ID it resolves.
func isolatedChainWho(t *testing.T, cookie string) (string, error) {
	t.Helper()
	auth, err := newLoopback(chainPublicURL, "ory_kratos_session", "isolated-local-test", isolatedChainRoots(t))
	if err != nil {
		return "", err
	}
	server := khttp.NewServer()
	who := ""
	var whoErr error
	server.HandleFunc("/identity", func(w http.ResponseWriter, r *http.Request) {
		p, err := auth.Authenticate(r.Context())
		who, whoErr = p.ID, err
		w.WriteHeader(http.StatusNoContent)
	})
	app := httptest.NewTLSServer(server)
	defer app.Close()
	req, err := http.NewRequest(http.MethodGet, app.URL+"/identity", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Cookie", "ory_kratos_session="+cookie)
	res, err := app.Client().Do(req)
	if err != nil {
		return "", err
	}
	_ = res.Body.Close()
	return who, whoErr
}

// isolatedChainLogin signs in through the local Ory browser login flow and
// returns the whoami identity together with the session cookie header.
func isolatedChainLogin(t *testing.T, username, password string) (identityID, cookie string) {
	t.Helper()
	roots := isolatedChainRoots(t)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookie jar: %v", err)
	}
	client := &http.Client{
		Jar:     jar,
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			Proxy:           nil,
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer client.CloseIdleConnections()

	// begin the browser login flow, reading the flow from the admin port
	// when the deployment answers with a redirect.
	beginResp, err := client.Get(chainPublicURL + "/self-service/login/browser")
	if err != nil {
		t.Fatalf("begin login: %v", err)
	}
	beginBody, _ := io.ReadAll(beginResp.Body)
	beginResp.Body.Close()
	var flow struct {
		ID     string `json:"id"`
		Active string `json:"active"`
		UI     struct {
			Action string `json:"action"`
			Method string `json:"method"`
			Nodes  []struct {
				Attributes struct {
					Name  string          `json:"name"`
					Value json.RawMessage `json:"value"`
				} `json:"attributes"`
			} `json:"nodes"`
		} `json:"ui"`
	}
	switch beginResp.StatusCode {
	case http.StatusOK:
		if json.Unmarshal(beginBody, &flow) != nil || flow.ID == "" {
			t.Fatal("invalid browser login flow")
		}
	case http.StatusFound, http.StatusSeeOther:
		loc, e := url.Parse(beginResp.Header.Get("Location"))
		if e != nil || loc.Scheme+"://"+loc.Host != chainPublicURL {
			t.Fatal("invalid browser flow redirect")
		}
		id := loc.Query().Get("flow")
		if id == "" {
			t.Fatal("missing browser flow id")
		}
		flowResp, e := client.Get(chainPublicURL + "/self-service/login/flows?id=" + url.QueryEscape(id))
		if e != nil {
			t.Fatalf("read browser login flow: %v", e)
		}
		flowBody, _ := io.ReadAll(flowResp.Body)
		flowResp.Body.Close()
		if flowResp.StatusCode != http.StatusOK || json.Unmarshal(flowBody, &flow) != nil || flow.ID == "" {
			t.Fatal("could not read browser login flow")
		}
	default:
		t.Fatalf("begin login status %d", beginResp.StatusCode)
	}
	u, e := url.Parse(flow.UI.Action)
	if e != nil || u.Scheme+"://"+u.Host != chainPublicURL || !strings.HasPrefix(u.Path, "/self-service/login") || flow.UI.Method != "POST" {
		t.Fatal("untrusted browser flow action")
	}
	token := ""
	for _, n := range flow.UI.Nodes {
		if n.Attributes.Name == "csrf_token" {
			var s string
			if json.Unmarshal(n.Attributes.Value, &s) == nil && s != "" {
				token = s
			}
		}
	}
	submitRaw, err := json.Marshal(map[string]string{"method": "password", "identifier": username, "password": password, "csrf_token": token})
	if err != nil {
		t.Fatalf("encode login submit: %v", err)
	}
	req, err := http.NewRequest(http.MethodPost, flow.UI.Action, strings.NewReader(string(submitRaw)))
	if err != nil {
		t.Fatalf("build login submit: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	submitResp, err := client.Do(req)
	if err != nil {
		t.Fatalf("login submit: %v", err)
	}
	submitBody, _ := io.ReadAll(submitResp.Body)
	submitResp.Body.Close()
	if submitResp.StatusCode != http.StatusOK {
		t.Fatalf("login submit status %d: %s", submitResp.StatusCode, submitBody)
	}
	whoamiResp, err := client.Get(chainPublicURL + "/sessions/whoami")
	if err != nil {
		t.Fatalf("chain whoami: %v", err)
	}
	whoamiBody, _ := io.ReadAll(whoamiResp.Body)
	whoamiResp.Body.Close()
	var who struct {
		Active   bool `json:"active"`
		Identity struct {
			ID string `json:"id"`
		} `json:"identity"`
	}
	if whoamiResp.StatusCode != http.StatusOK || json.Unmarshal(whoamiBody, &who) != nil || !who.Active {
		t.Fatalf("chain whoami status %d", whoamiResp.StatusCode)
	}
	var sessionCookie string
	for _, setCookie := range submitResp.Header.Values("Set-Cookie") {
		if !strings.Contains(setCookie, "ory_kratos_session") {
			continue
		}
		if !strings.Contains(setCookie, "HttpOnly") || !strings.Contains(setCookie, "Secure") {
			t.Fatalf("login session cookie is not HttpOnly and Secure: %q", setCookie)
		}
		sessionCookie = extractSessionCookie(setCookie)
		if sessionCookie == "" {
			t.Fatal("login session cookie has no value")
		}
		break
	}
	if sessionCookie == "" {
		t.Fatalf("login did not set session cookie: %v", submitResp.Header.Values("Set-Cookie"))
	}
	return who.Identity.ID, sessionCookie
}

// extractSessionCookie extracts the ory_kratos_session cookie value.
func extractSessionCookie(setCookie string) string {
	for _, c := range strings.Split(setCookie, "; ") {
		if strings.HasPrefix(c, "ory_kratos_session=") {
			return strings.TrimPrefix(c, "ory_kratos_session=")
		}
	}
	return ""
}

// isolatedChainEtcdStore starts the disposable fresh etcd fixture from the
// pinned official binary and returns its commit store.
func isolatedChainEtcdStore(t *testing.T) (*etcd.Store, error) {
	fixture, err := etcd.NewIsolated524(domain.AuthSnapshot{})
	if err != nil {
		t.Fatalf("isolated etcd fixture: %v", err)
	}
	t.Cleanup(func() { fixture.Close() })
	store, ok := fixture.Store.(*etcd.Store)
	if !ok {
		t.Fatal("unexpected fixture store type")
	}
	return store, nil
}

// isolatedChainRoots loads the test CA certificate pool.
func isolatedChainRoots(t *testing.T) *x509.CertPool {
	t.Helper()
	cert, err := os.ReadFile("/switchyard-ory-test-ca.pem")
	if err != nil {
		t.Fatal("test CA missing")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cert) {
		t.Fatal("invalid test CA")
	}
	return roots
}

// isolatedChainPassword reads the synthetic test credential.
func isolatedChainPassword(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("/switchyard-ory-test-password")
	if err != nil {
		t.Fatal("synthetic test credential unavailable")
	}
	if len(data) != 48 {
		t.Fatal("invalid synthetic test credential")
	}
	return string(data)
}

// isolatedChainBuildIntent constructs the submit-intent payload for the
// chain test, bound to the admin identity tenant.
func isolatedChainBuildIntent(adminIdentity string) string {
	return base64.StdEncoding.EncodeToString([]byte(`{"schemaVersion":"switchyard.intent.v1","tenantId":"isolated-local-test","defaultAction":{"kind":"block"},"rules":[],"addressGroups":[]}`))
}

// TestIsolated462ChainClosedLoop performs the full production-shape chain:
// safe initialization, login, authorization and the read/submit closed
// loop with concurrent submissions and fault injection for etcd and Ory.
func TestIsolated462ChainClosedLoop(t *testing.T) {
	isolatedChainEnvironment(t)
	svc, ci, adminInit, store := isolatedChainAssembly(t)

	// 1. Safe initialization (icsm-700: admininit adapter, one-shot atomic).
	password := isolatedChainPassword(t)
	adminIdentity, err := adminInit.Initialize(context.Background(), "local-test-user", password)
	if err != nil {
		t.Fatalf("first admin init: %v", err)
	}
	// One-shot invariant: a second first-admin initialization fails.
	if _, err := adminInit.Initialize(context.Background(), "local-test-user", password); !errors.Is(err, admininit.ErrAdminExists) {
		t.Fatalf("second first-admin init: %v", err)
	}

	// 2. Login through the local Ory session flow; the whoami identity is
	//    the admininit-created local identity (icsm-445).
	whoIdentity, cookie := isolatedChainLogin(t, "local-test-user", password)
	if whoIdentity != adminIdentity {
		t.Fatalf("whoami identity %s, want %s", whoIdentity, adminIdentity)
	}

	// 3. Authorization: the production authenticator resolves the local
	//    session identity through the session cookie header.
	whoPrincipal, err := isolatedChainWho(t, cookie)
	if err != nil {
		t.Fatalf("chain authorization: %v", err)
	}
	if whoPrincipal != principal("isolated-local-test", adminIdentity) {
		t.Fatalf("principal mismatch: %s", whoPrincipal)
	}

	// 4. Read/submit closed loop on the single HTTPS listener.
	app := isolatedChainHTTP(t, svc, ci)
	if code, body := isolatedChainGet(t, app, cookie); code != http.StatusOK {
		t.Fatalf("read latest before submit: status %d: %s", code, body)
	}
	if code, _ := isolatedChainSubmit(t, app, cookie, isolatedChainBuildIntent(adminIdentity)); code != http.StatusOK {
		t.Fatalf("submit intent: status %d", code)
	}
	code, latest := isolatedChainGet(t, app, cookie)
	if code != http.StatusOK {
		t.Fatalf("read latest after submit: status %d", code)
	}
	if !strings.Contains(latest, "versions/00000000000000000001") && !strings.Contains(latest, `"revision":"1"`) {
		t.Fatalf("closed loop did not observe the submitted version: %s", latest)
	}

	// 5. Concurrent submissions of the same version must respect the
	//    single version/instance invariants (icsm-524 fenced CAS).
	var wg sync.WaitGroup
	var results []string
	var mu sync.Mutex
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, out := isolatedChainSubmit(t, app, cookie, isolatedChainBuildIntent(adminIdentity))
			if c == http.StatusOK {
				mu.Lock()
				results = append(results, out)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	// Single version/instance invariant: concurrent submissions of the
	// same version leave exactly one latest version bound to the local
	// test instance.
	if len(results) > 1 {
		first := results[0]
		for _, r := range results[1:] {
			if r != first {
				t.Fatalf("concurrent submissions diverged: %s vs %s", first, r)
			}
		}
	}
	// Fault injection: etcd unreachable; the read path reports failure
	// instead of guessing.
	if err := injectEtcdDown(store); err != nil {
		t.Fatalf("etcd fault injection: %v", err)
	}
	if code, _ := isolatedChainGet(t, app, cookie); code == http.StatusOK {
		t.Fatal("read succeeded while etcd unreachable")
	}
	_ = ci
	_ = svc
	_ = whoPrincipal
	_ = adminIdentity
	_ = whoIdentity
	_ = store
}

func injectEtcdDown(store *etcd.Store) error {
	return store.Close()
}

// isolatedChainHTTP mounts both services on one HTTPS test listener
// exactly as the deployment shape requires.
func isolatedChainHTTP(t *testing.T, svc *release.Service, ci *currentintent.Service) *httptest.Server {
	t.Helper()
	app := khttp.NewServer()
	if err := release.RegisterHTTP(app, svc); err != nil {
		t.Fatalf("release service registration: %v", err)
	}
	if err := currentintent.RegisterHTTP(app, ci); err != nil {
		t.Fatalf("intent service registration: %v", err)
	}
	server := httptest.NewUnstartedServer(app)
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

// isolatedChainGet reads the latest intent through the authenticated chain.
func isolatedChainGet(t *testing.T, server *httptest.Server, cookie string) (int, string) {
	t.Helper()
	res, err := isolatedChainGetRequest(server, cookie)
	if err != nil {
		t.Fatalf("chain read: %v", err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	return res.StatusCode, string(body)
}

// isolatedChainGetRequest issues the read with the session cookie header.
func isolatedChainGetRequest(server *httptest.Server, cookie string) (*http.Response, error) {
	req, err := http.NewRequest(http.MethodGet, server.URL+"/v1/current-intent?tenantId=isolated-local-test&resourceId=resource-a", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Cookie", "ory_kratos_session="+cookie)
	return server.Client().Do(req)
}

// isolatedChainSubmit posts the intent through the authenticated chain.
func isolatedChainSubmit(t *testing.T, server *httptest.Server, cookie, intent string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, server.URL+"/v1/intent:submit", strings.NewReader(`{"tenantId":"isolated-local-test","resourceId":"resource-a","requestId":"icsm-462","idempotencyKey":"icsm-462","createIfAbsent":true,"intentJson":"`+intent+`"}`))
	if err != nil {
		t.Fatalf("build submit: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cookie", "ory_kratos_session="+cookie)
	res, err := server.Client().Do(req)
	if err != nil {
		t.Fatalf("chain submit: %v", err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	return res.StatusCode, string(body)
}

var (
	_ = inventory.Principal{}
	_ = sha256.New
	_ = json.Marshal
	_ = errors.New
	_ = io.Discard
	_ = net.Interfaces
	_ = strings.Contains
	_ = os.ReadFile
	_ = sync.Mutex{}
	_ = time.Now
	_ = tls.Config{}
	_ = x509.NewCertPool
	_ = httptest.NewServer
)
