package oryauth

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"switchyard/internal/service/browserwrite"
	"switchyard/internal/service/inventory"
)

const maxPasswordLoginBody = 16 << 10

type LoginAttemptLimiter interface {
	Admit(context.Context, netip.Addr, string) (bool, error)
}

type Browser struct {
	target   *url.URL
	host     string
	client   *http.Client
	limiter  LoginAttemptLimiter
	auth     *Authenticator
	mutation http.Handler
}

// NewBrowser brokers local Kratos browser flows over a direct TLS origin. Raw
// admin, native login, recovery and unreviewed self-service paths stay closed.
func NewBrowser(upstream, origin string, roots *x509.CertPool, limiter LoginAttemptLimiter, auth *Authenticator) (*Browser, error) {
	target, err := loopbackEndpoint(upstream)
	if err != nil || roots == nil || limiter == nil || auth == nil || auth.sessions == nil {
		return nil, ErrUnavailable
	}
	public, err := url.Parse(origin)
	if err != nil {
		return nil, ErrUnavailable
	}
	browser := &Browser{target: target, host: public.Host, limiter: limiter, auth: auth,
		client: &http.Client{
			Timeout: 6 * time.Second,
			Transport: &http.Transport{
				Proxy:                  nil,
				DialContext:            (&net.Dialer{Timeout: timeout}).DialContext,
				TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots.Clone(), VerifyConnection: auth.verifyPeer},
				TLSHandshakeTimeout:    timeout,
				ResponseHeaderTimeout:  5 * time.Second,
				MaxResponseHeaderBytes: 32 << 10,
				MaxConnsPerHost:        32,
				DisableCompression:     true,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
	browser.mutation, err = browserwrite.NewRestricted(origin, http.HandlerFunc(browser.serveMutation))
	if err != nil {
		return nil, ErrUnavailable
	}
	return browser, nil
}

func (b *Browser) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if r.TLS == nil || !r.TLS.HandshakeComplete || r.Host != b.host || r.URL.RawPath != "" || r.URL.ForceQuery {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	switch r.URL.Path {
	case retirementStepUpStartPath, retirementStepUpFinishPath:
		b.mutation.ServeHTTP(w, r)
	case "/self-service/login", "/self-service/logout", "/self-service/settings", "/self-service/settings/recover":
		b.mutation.ServeHTTP(w, r)
	case "/self-service/login/browser", "/self-service/login/flows":
		if r.Method != http.MethodGet || !validBrowserQuery(r.URL) {
			http.Error(w, "Invalid login request", http.StatusBadRequest)
			return
		}
		if b.admit(w, r, "") {
			b.proxy(w, r, http.MethodGet, r.URL.Path, r.URL.RawQuery, nil, nil)
		}
	case "/self-service/settings/browser", "/self-service/settings/flows":
		b.readSettings(w, r)
	default:
		http.NotFound(w, r)
	}
}

func validBrowserQuery(u *url.URL) bool {
	if u.Path == "/self-service/login/browser" || u.Path == "/self-service/settings/browser" {
		return u.RawQuery == ""
	}
	name := "flow"
	if u.Path == "/self-service/login/flows" || u.Path == "/self-service/settings/flows" {
		name = "id"
	}
	value, ok := strings.CutPrefix(u.RawQuery, name+"=")
	return ok && canonicalUUID(value)
}

func (b *Browser) serveMutation(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case retirementStepUpStartPath:
		b.startRetirementStepUp(w, r)
		return
	case retirementStepUpFinishPath:
		b.finishRetirementStepUp(w, r)
		return
	}
	if r.URL.Path == "/self-service/settings" || r.URL.Path == "/self-service/settings/recover" {
		b.changePassword(w, r)
		return
	}
	if r.URL.Path == "/self-service/logout" {
		if r.URL.RawQuery != "" || r.ContentLength != 0 {
			http.Error(w, "Invalid logout request", http.StatusBadRequest)
			return
		}
		b.logout(w, r)
		return
	}
	if !validBrowserQuery(r.URL) {
		http.Error(w, "Invalid login request", http.StatusBadRequest)
		return
	}
	body, err := readPasswordBody(w, r)
	if err != nil {
		http.Error(w, "Invalid login request", http.StatusBadRequest)
		return
	}
	defer clear(body)
	account, ok := loginAccount(body)
	if !ok {
		http.Error(w, "Invalid login request", http.StatusBadRequest)
		return
	}
	if !b.admit(w, r, account) {
		return
	}
	version, err := b.auth.sessions.LoginVersion(r.Context(), account)
	if err != nil {
		http.Error(w, "Login unavailable", http.StatusServiceUnavailable)
		return
	}
	b.proxy(w, r, http.MethodPost, r.URL.Path, r.URL.RawQuery, body, &pendingLogin{account: account, version: version})
}

func readPasswordBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || r.Body == nil || r.ContentLength > maxPasswordLoginBody ||
		r.Header.Get("Content-Encoding") != "" {
		return nil, ErrUnavailable
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxPasswordLoginBody))
	if err != nil {
		clear(body)
		return nil, ErrUnavailable
	}
	return body, nil
}

func loginAccount(body []byte) (string, bool) {
	var fields map[string]string
	if !strictJSON(body) || json.Unmarshal(body, &fields) != nil || len(fields) != 4 ||
		fields["method"] != "password" || fields["password"] == "" || len(fields["password"]) > 72 || fields["csrf_token"] == "" {
		return "", false
	}
	account := fields["identifier"]
	return account, validAccount(account)
}

func validAccount(account string) bool {
	if len(account) < 3 || len(account) > 64 {
		return false
	}
	for _, ch := range account {
		if (ch < 'a' || ch > 'z') && (ch < '0' || ch > '9') && !strings.ContainsRune("._-", ch) {
			return false
		}
	}
	return true
}

func (b *Browser) admit(w http.ResponseWriter, r *http.Request, account string) bool {
	remote, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || remote.Addr().Zone() != "" {
		http.Error(w, "Login unavailable", http.StatusServiceUnavailable)
		return false
	}
	ok, err := b.limiter.Admit(r.Context(), remote.Addr().Unmap(), account)
	switch {
	case err != nil:
		http.Error(w, "Login unavailable", http.StatusServiceUnavailable)
	case !ok:
		http.Error(w, "Try again later", http.StatusTooManyRequests)
	default:
		return true
	}
	return false
}

func (b *Browser) request(r *http.Request, method, path, query string, body []byte) (*http.Response, error) {
	return b.requestBrowserFlow(r, method, path, query, body, false)
}

func (b *Browser) requestBrowserFlow(r *http.Request, method, path, query string, body []byte, refresh bool) (*http.Response, error) {
	target := *b.target
	target.Path, target.RawQuery = path, query
	out, err := http.NewRequestWithContext(r.Context(), method, target.String(), bytes.NewReader(body))
	if err != nil {
		return nil, ErrUnavailable
	}
	out.Host = b.host
	out.Header.Set("Accept", "application/json")
	for _, header := range []string{"Cookie", "Origin", "Sec-Fetch-Site"} {
		out.Header[header] = r.Header.Values(header)
	}
	if path == "/self-service/login" || path == "/self-service/login/browser" || path == "/self-service/login/flows" {
		// Ordinary password login starts independently of a retained session.
		// A dedicated refresh must keep the current session and flow CSRF cookies.
		out.Header.Del("Cookie")
		var size int
		for _, line := range r.Header.Values("Cookie") {
			size += len(line)
			cookies, err := http.ParseCookie(line)
			if size > maxCookieBytes || err != nil {
				return nil, ErrUnavailable
			}
			for _, cookie := range cookies {
				if cookie.Name != retirementStepUpCookie && (refresh || cookie.Name != b.auth.cookieName) {
					out.AddCookie(cookie)
				}
			}
		}
	}
	if method == http.MethodPost {
		out.Header.Set("Content-Type", "application/json")
	}
	return b.client.Do(out)
}

type pendingLogin struct {
	account string
	version int64
}

func (b *Browser) proxy(w http.ResponseWriter, r *http.Request, method, path, query string, body []byte, login *pendingLogin) {
	response, err := b.request(r, method, path, query, body)
	if err != nil {
		http.Error(w, "Identity service unavailable", http.StatusServiceUnavailable)
		return
	}
	defer response.Body.Close()
	status := response.StatusCode
	if status != http.StatusOK && status != http.StatusNoContent && status != http.StatusBadRequest &&
		status != http.StatusUnauthorized && status != http.StatusForbidden && status != http.StatusGone {
		http.Error(w, "Identity service unavailable", http.StatusServiceUnavailable)
		return
	}
	if response.Header.Get("Location") != "" || !validBrowserCookies(response) {
		http.Error(w, "Invalid identity service response", http.StatusBadGateway)
		return
	}
	var data []byte
	if status != http.StatusNoContent {
		data, err = browserResponseBody(response)
		if err != nil {
			http.Error(w, "Invalid identity service response", http.StatusBadGateway)
			return
		}
	}
	if login != nil && status == http.StatusOK {
		if err := b.activateLogin(r.Context(), response, data, *login); err != nil {
			if errors.Is(err, ErrInactive) {
				http.Error(w, "Login rejected", http.StatusBadRequest)
				return
			}
			http.Error(w, "Login unavailable", http.StatusServiceUnavailable)
			return
		}
	}
	if status != http.StatusNoContent {
		w.Header().Set("Content-Type", "application/json")
	}
	for _, cookie := range response.Header.Values("Set-Cookie") {
		w.Header().Add("Set-Cookie", cookie)
	}
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

func (b *Browser) activateLogin(ctx context.Context, response *http.Response, data []byte, login pendingLogin) error {
	if login.version == 0 {
		return ErrInactive
	}
	session, proof, err := b.loginResponseSession(ctx, response, data, login.account)
	if err != nil {
		return err
	}
	return b.auth.sessions.Register(ctx, session, login.version, proof)
}

func (b *Browser) loginResponseSession(ctx context.Context, response *http.Response, data []byte, account string) (SessionRef, CookieProof, error) {
	var result struct {
		Session struct {
			ID       string `json:"id"`
			Identity struct {
				ID string `json:"id"`
			} `json:"identity"`
		} `json:"session"`
	}
	if json.Unmarshal(data, &result) != nil || !canonicalUUID(result.Session.ID) {
		return SessionRef{}, CookieProof{}, ErrUnavailable
	}
	value := ""
	for _, cookie := range response.Cookies() {
		if cookie.Name != b.auth.cookieName {
			continue
		}
		if value != "" || cookie.Path != "/" || cookie.Quoted || len(cookie.Value) == 0 || len(cookie.Value) > 4096 {
			return SessionRef{}, CookieProof{}, ErrUnavailable
		}
		value = cookie.Value
	}
	if value == "" {
		return SessionRef{}, CookieProof{}, ErrUnavailable
	}
	session, err := b.auth.lookupSession(ctx, value)
	if err != nil || session.ID != result.Session.ID || session.IdentityID != result.Session.Identity.ID || session.Account != account {
		return SessionRef{}, CookieProof{}, ErrUnavailable
	}
	return session, b.auth.cookieProof(value), nil
}

func validBrowserCookies(response *http.Response) bool {
	cookies := response.Cookies()
	if len(cookies) != len(response.Header.Values("Set-Cookie")) {
		return false
	}
	for _, cookie := range cookies {
		if cookie.Domain != "" || !cookie.Secure || !cookie.HttpOnly {
			return false
		}
	}
	return true
}

func browserResponseBody(response *http.Response) ([]byte, error) {
	media, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || response.Header.Get("Content-Encoding") != "" {
		return nil, ErrUnavailable
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil || len(body) > maxResponseBytes || !strictJSON(body) {
		return nil, ErrUnavailable
	}
	return body, nil
}

func (b *Browser) logout(w http.ResponseWriter, r *http.Request) {
	session, err := b.auth.requestSession(r)
	if errors.Is(err, inventory.ErrUnauthenticated) {
		http.Error(w, "Authentication required", http.StatusUnauthorized)
		return
	}
	if err != nil || b.auth.sessions.Revoke(r.Context(), session) != nil {
		http.Error(w, "Logout unavailable", http.StatusServiceUnavailable)
		return
	}
	// The Kratos logout token travels only on this private connection.
	response, err := b.request(r, http.MethodGet, "/self-service/logout/browser", "", nil)
	if err != nil {
		http.Error(w, "Logout unavailable", http.StatusServiceUnavailable)
		return
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusUnauthorized {
		http.Error(w, "Authentication required", http.StatusUnauthorized)
		return
	}
	var flow struct {
		Token string `json:"logout_token"`
	}
	body, err := browserResponseBody(response)
	if response.StatusCode != http.StatusOK || err != nil || json.Unmarshal(body, &flow) != nil || flow.Token == "" || len(flow.Token) > 256 {
		http.Error(w, "Logout unavailable", http.StatusServiceUnavailable)
		return
	}
	query := url.Values{"token": {flow.Token}}
	b.proxy(w, r, http.MethodGet, "/self-service/logout", query.Encode(), nil, nil)
}
