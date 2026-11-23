package oryauth

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"switchyard/internal/service/inventory"
)

const publicURL = "https://127.0.0.1:4433"
const adminURL = "http://127.0.0.1:4434"
const testUser = "local-test-user"

type response struct {
	status  int
	headers http.Header
	body    []byte
}

func do(t *testing.T, c *http.Client, method, raw string, body []byte, contentType string) response {
	t.Helper()
	u, e := url.Parse(raw)
	if e != nil || (u.Scheme+"://"+u.Host != publicURL && u.Scheme+"://"+u.Host != adminURL) || u.User != nil {
		t.Fatal("request is not pinned to isolated loopback")
	}
	req, e := http.NewRequest(method, raw, bytes.NewReader(body))
	if e != nil {
		t.Fatal("cannot construct local request")
	}
	req.Header.Set("Accept", "application/json")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if method == http.MethodPost && u.Scheme == "https" {
		req.Header.Set("Origin", publicURL)
	}
	res, e := c.Do(req)
	if e != nil {
		t.Fatal("isolated request failed")
	}
	defer res.Body.Close()
	b, e := io.ReadAll(io.LimitReader(res.Body, 128<<10))
	if e != nil {
		t.Fatal("isolated response failed")
	}
	return response{res.StatusCode, res.Header.Clone(), b}
}

type flow struct {
	ID string `json:"id"`
	UI struct {
		Action string `json:"action"`
		Method string `json:"method"`
		Nodes  []struct {
			Attributes struct {
				Name  string `json:"name"`
				Value any    `json:"value"`
			} `json:"attributes"`
		} `json:"nodes"`
	} `json:"ui"`
}

func begin(t *testing.T, c *http.Client) flow {
	t.Helper()
	r := do(t, c, http.MethodGet, publicURL+"/self-service/login/browser", nil, "")
	var f flow
	switch r.status {
	case http.StatusOK:
		if json.Unmarshal(r.body, &f) != nil {
			t.Fatal("invalid browser login flow")
		}
	case http.StatusFound, http.StatusSeeOther:
		loc, e := url.Parse(r.headers.Get("Location"))
		if e != nil || loc.Scheme+"://"+loc.Host != publicURL {
			t.Fatal("invalid browser flow redirect")
		}
		id := loc.Query().Get("flow")
		if id == "" {
			t.Fatal("missing browser flow id")
		}
		r = do(t, c, http.MethodGet, publicURL+"/self-service/login/flows?id="+url.QueryEscape(id), nil, "")
		if r.status != http.StatusOK || json.Unmarshal(r.body, &f) != nil {
			t.Fatal("could not read browser login flow")
		}
	default:
		t.Fatalf("unexpected browser flow status %d", r.status)
	}
	u, e := url.Parse(f.UI.Action)
	if e != nil || u.Scheme+"://"+u.Host != publicURL || !strings.HasPrefix(u.Path, "/self-service/login") || f.UI.Method != "POST" {
		t.Fatal("untrusted browser flow action")
	}
	return f
}
func csrf(t *testing.T, f flow) string {
	t.Helper()
	for _, n := range f.UI.Nodes {
		if n.Attributes.Name == "csrf_token" {
			s, ok := n.Attributes.Value.(string)
			if ok && s != "" {
				return s
			}
		}
	}
	t.Fatal("missing browser CSRF token")
	return ""
}

func checkPrivateFile(t *testing.T, name string) {
	t.Helper()
	fi, err := os.Stat(name)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0600 {
		t.Fatal("private test file permissions invalid")
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 1000 {
		t.Fatal("private test file owner invalid")
	}
}
func submit(t *testing.T, c *http.Client, f flow, password, token string) response {
	t.Helper()
	b, e := json.Marshal(map[string]any{"method": "password", "identifier": testUser, "password": password, "csrf_token": token})
	if e != nil {
		t.Fatal("cannot encode local login")
	}
	return do(t, c, http.MethodPost, f.UI.Action, b, "application/json")
}

func TestIsolatedLocalAccount(t *testing.T) {
	if os.Getenv("SWITCHYARD_ORY_ISOLATED") != "1" {
		t.Skip("requires dedicated disposable containers")
	}
	if os.Geteuid() != 1000 {
		t.Fatal("unexpected test user")
	}
	checkPrivateFile(t, "/switchyard-ory-test-marker")
	checkPrivateFile(t, "/switchyard-ory-test-password")
	exe, e := os.Stat("/proc/self/exe")
	if e != nil || !exe.Mode().IsRegular() || exe.Mode().Perm()&0111 == 0 || exe.Mode().Perm()&0022 != 0 {
		t.Fatal("test executable permissions invalid")
	}
	if st, ok := exe.Sys().(*syscall.Stat_t); !ok || st.Uid != 1000 {
		t.Fatal("test executable owner invalid")
	}
	marker := os.Getenv("SWITCHYARD_ORY_MARKER")
	if !regexp.MustCompile(`^[0-9a-f]{48}$`).MatchString(marker) {
		t.Fatal("invalid isolation marker")
	}
	m, e := os.ReadFile("/switchyard-ory-test-marker")
	if e != nil || string(m) != marker {
		t.Fatal("isolation marker absent")
	}
	if _, e = os.Stat("/.dockerenv"); e != nil {
		t.Fatal("not inside isolated container")
	}
	pid1, e := os.ReadFile("/proc/1/comm")
	if e != nil || strings.TrimSpace(string(pid1)) != "postgres" {
		t.Fatal("unexpected isolated container")
	}
	ifaces, e := net.Interfaces()
	if e != nil {
		t.Fatal("cannot inspect network")
	}
	for _, i := range ifaces {
		if i.Flags&net.FlagLoopback == 0 {
			t.Fatal("external network interface present")
		}
	}
	passwordBytes, e := os.ReadFile("/switchyard-ory-test-password")
	if e != nil {
		t.Fatal("synthetic test credential unavailable")
	}
	password := string(passwordBytes)
	if !regexp.MustCompile(`^[0-9a-f]{48}$`).MatchString(password) {
		t.Fatal("invalid synthetic test credential")
	}
	cert, e := os.ReadFile("/switchyard-ory-test-ca.pem")
	if e != nil {
		t.Fatal("test CA missing")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cert) {
		t.Fatal("invalid test CA")
	}
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	client := &http.Client{Jar: jar, Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	// Retry only local TLS health while the freshly created Kratos starts.
	ready := false
	until := time.Now().Add(35 * time.Second)
	for time.Now().Before(until) {
		req, _ := http.NewRequest(http.MethodGet, publicURL+"/health/ready", nil)
		res, err := client.Do(req)
		if err == nil {
			_ = res.Body.Close()
			if res.StatusCode == http.StatusOK {
				ready = true
				break
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	if !ready {
		t.Fatal("isolated Kratos did not become ready")
	}
	identities := do(t, client, http.MethodGet, adminURL+"/admin/identities", nil, "")
	var initial []json.RawMessage
	if identities.status != http.StatusOK || json.Unmarshal(identities.body, &initial) != nil || len(initial) != 0 {
		t.Fatal("isolated identity store is not initially empty")
	}
	for _, path := range []string{"/self-service/registration/api", "/self-service/registration/browser"} {
		r := do(t, client, http.MethodGet, publicURL+path, nil, "")
		var failure struct {
			Error struct {
				ID string `json:"id"`
			} `json:"error"`
		}
		if r.status != http.StatusBadRequest || json.Unmarshal(r.body, &failure) != nil || failure.Error.ID != "self_service_flow_disabled" {
			t.Fatalf("registration %s was not explicitly disabled", path)
		}
	}
	identities = do(t, client, http.MethodGet, adminURL+"/admin/identities", nil, "")
	if identities.status != http.StatusOK || json.Unmarshal(identities.body, &initial) != nil || len(initial) != 0 {
		t.Fatal("registration attempts changed the identity store")
	}
	payload, e := json.Marshal(map[string]any{"schema_id": "default", "traits": map[string]any{"username": testUser}, "credentials": map[string]any{"password": map[string]any{"config": map[string]any{"password": password}}}})
	if e != nil {
		t.Fatal("cannot encode test identity")
	}
	r := do(t, client, http.MethodPost, adminURL+"/admin/identities", payload, "application/json")
	if r.status != http.StatusCreated {
		t.Fatalf("isolated identity creation status %d", r.status)
	}
	var created struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(r.body, &created) != nil || created.ID == "" {
		t.Fatal("missing created identity")
	}
	if r = do(t, client, http.MethodGet, publicURL+"/sessions/whoami", nil, ""); r.status != http.StatusUnauthorized {
		t.Fatal("unauthenticated session accepted")
	}
	f := begin(t, client)
	wrong := submit(t, client, f, "wrong-password-for-local-test", csrf(t, f))
	if (wrong.status != http.StatusBadRequest && wrong.status != http.StatusUnauthorized) || bytes.Contains(wrong.body, []byte(password)) || bytes.Contains(wrong.body, []byte("wrong-password-for-local-test")) {
		t.Fatal("incorrect-password response was unsafe")
	}
	if r = do(t, client, http.MethodGet, publicURL+"/sessions/whoami", nil, ""); r.status != http.StatusUnauthorized {
		t.Fatal("incorrect password created session")
	}
	f = begin(t, client)
	noCSRF := submit(t, client, f, password, "")
	if noCSRF.status != http.StatusBadRequest && noCSRF.status != http.StatusForbidden {
		t.Fatal("login without CSRF was not rejected")
	}
	if r = do(t, client, http.MethodGet, publicURL+"/sessions/whoami", nil, ""); r.status != http.StatusUnauthorized {
		t.Fatal("login without CSRF created session")
	}
	f = begin(t, client)
	ok := submit(t, client, f, password, csrf(t, f))
	if ok.status != http.StatusOK {
		t.Fatalf("local login status %d", ok.status)
	}
	if bytes.Contains(ok.body, []byte(password)) {
		t.Fatal("login response exposed password")
	}
	secureSession := false
	var originalSession *http.Cookie
	for _, c := range (&http.Response{Header: ok.headers}).Cookies() {
		if c.Name == "ory_kratos_session" && c.Secure && c.HttpOnly {
			secureSession = true
			originalSession = c
		}
	}
	if !secureSession {
		t.Fatal("login did not set a secure, HTTP-only session cookie")
	}
	r = do(t, client, http.MethodGet, publicURL+"/sessions/whoami", nil, "")
	if r.status != http.StatusOK {
		t.Fatal("valid session not recognized")
	}
	var session struct {
		Active   bool `json:"active"`
		Identity struct {
			ID string `json:"id"`
		} `json:"identity"`
	}
	if json.Unmarshal(r.body, &session) != nil || !session.Active || session.Identity.ID != created.ID {
		t.Fatal("wrong local session identity")
	}
	// Connect the unchanged production authentication logic through its
	// package-private loopback-only test constructor and the real Ory SDK.
	auth, err := newLoopback(publicURL, "ory_kratos_session", "isolated-local-test", roots)
	if err != nil {
		t.Fatal("cannot construct isolated authenticator")
	}
	t.Cleanup(auth.client.GetConfig().HTTPClient.CloseIdleConnections)
	cookieHeader := originalSession.Name + "=" + originalSession.Value
	got := callAuth(t, auth, []string{cookieHeader}, nil)
	if got.err != nil || got.p.ID != principal("isolated-local-test", created.ID) {
		t.Fatal("authenticator did not return the created identity")
	}
	got = callAuth(t, auth, []string{cookieHeader + "; " + cookieHeader}, nil)
	if !errors.Is(got.err, inventory.ErrUnauthenticated) || got.p != (inventory.Principal{}) {
		t.Fatal("duplicate session cookie accepted")
	}
	checkReleaseAfterLogout := isolatedRelease(t, auth, principal("isolated-local-test", created.ID), cookieHeader)
	checkEtcdReleaseAfterLogout := isolatedEtcdRelease(t, auth, principal("isolated-local-test", created.ID), cookieHeader)
	logout := do(t, client, http.MethodGet, publicURL+"/self-service/logout/browser", nil, "")
	if logout.status != http.StatusOK {
		t.Fatalf("logout initiation status %d", logout.status)
	}
	var out struct {
		URL string `json:"logout_url"`
	}
	if json.Unmarshal(logout.body, &out) != nil || out.URL == "" {
		t.Fatal("invalid logout response")
	}
	r = do(t, client, http.MethodGet, out.URL, nil, "")
	if r.status != http.StatusNoContent && r.status != http.StatusSeeOther && r.status != http.StatusFound && r.status != http.StatusOK {
		t.Fatalf("logout status %d", r.status)
	}
	r = do(t, client, http.MethodGet, publicURL+"/sessions/whoami", nil, "")
	if r.status != http.StatusUnauthorized {
		t.Fatal("logged out session accepted")
	}
	// Re-send the exact original cookie with an independent jar. This proves
	// server-side invalidation, not merely browser cookie deletion.
	replayJar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal("cannot create independent jar")
	}
	public, err := url.Parse(publicURL)
	if err != nil {
		t.Fatal("invalid fixed public URL")
	}
	replayJar.SetCookies(public, []*http.Cookie{originalSession})
	replayClient := &http.Client{Jar: replayJar, Timeout: 3 * time.Second, Transport: client.Transport, CheckRedirect: client.CheckRedirect}
	r = do(t, replayClient, http.MethodGet, publicURL+"/sessions/whoami", nil, "")
	if r.status != http.StatusUnauthorized {
		t.Fatal("server accepted the pre-logout cookie")
	}
	got = callAuth(t, auth, []string{cookieHeader}, nil)
	// A remote 401 is intentionally classified as unavailable: the adapter
	// does not claim to distinguish revocation from backend failure.
	if !errors.Is(got.err, ErrUnavailable) || got.p != (inventory.Principal{}) {
		t.Fatal("authenticator accepted the revoked session")
	}
	checkReleaseAfterLogout()
	checkEtcdReleaseAfterLogout()
}
