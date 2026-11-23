// Package login orchestrates a restricted server-side OIDC authorization-code
// login. It provides no production store, token exchange, session reader,
// CSRF protection, authorization or default network connectivity. Concurrent
// logins may overwrite the browser's session cookie in response-arrival order;
// no account-switch ordering or old-session revocation is guaranteed here.
package login

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"time"

	"golang.org/x/oauth2"
	oidc "switchyard/internal/auth/oidc"
)

const (
	bindingCookie            = "__Host-switchyard-login-"
	sessionCookie            = "__Host-switchyard-session"
	maxQuery                 = 8192
	maxCredential            = 4096
	maxPresentedLoginCookies = 8
	maxCookieHeaderBytes     = 32 << 10
)

// ErrTransactionNotFound must mean the store definitively found no usable
// matching transaction. Backend errors, including ambiguous outcomes, must
// not be wrapped as this sentinel.
var ErrTransactionNotFound = errors.New("login transaction not found")

type Digest [32]byte

// Transaction contains secrets and must be protected in storage and logs.
type Transaction struct {
	State        Digest
	Browser      Digest
	Nonce        string
	PKCEVerifier string
	ExpiresAt    time.Time
}

// Transactions implementations must durably preserve uniqueness on Create;
// atomically enforce bounded global capacity and, where applicable, tenant or
// trusted client quotas; and reclaim expired records. Capacity exhaustion must
// fail Create without storing a transaction. Per-client quotas require a
// trusted client identity and cannot be inferred from untrusted headers.
// Consume must atomically test state, browser binding and expiry and consume
// only a matching, unexpired transaction once across all serving replicas,
// using authoritative time at the atomic operation rather than a caller's
// potentially stale pre-operation timestamp.
// It must not restore a transaction after timeout or an uncertain result.
// A production implementation must protect transaction secrets and delete
// expired records; process-local implementations are not production stores.
// The deployment also needs ingress rate limiting; TTL and storage capacity do
// not limit request rate. This package supplies no production store or limiter.
type Transactions interface {
	Create(context.Context, Transaction) error
	Consume(context.Context, Digest, Digest) (Transaction, error)
}

type ExchangeRequest struct {
	TokenEndpoint, ClientID, RedirectURI string
	Code, PKCEVerifier                   string
}

// Exchanger must use the exact pinned request endpoint and client settings,
// server TLS verification, bounded requests/responses and no unsafe redirects.
// It returns only the id_token field from the token endpoint response. It must
// not log credentials or return sensitive text in errors. No implementation or
// network access is provided by this package.
type Exchanger interface {
	Exchange(context.Context, ExchangeRequest) (string, error)
}

// IDTokenVerifier verifies a token obtained from the trusted exchange, including
// issuer, audience, signature, expiry, issued-at and the supplied nonce.
// Binding is immutable and declares the issuer and client audience it checks;
// Verify must return ClientID taken from the verified token's audience.
type IDTokenVerifier interface {
	Verify(context.Context, string, string) (oidc.Identity, error)
	Binding() (issuer, clientID string)
}

type Session struct {
	ID        Digest
	Identity  oidc.Identity
	ExpiresAt time.Time
}

// Sessions creates an opaque-ID session without overwriting an existing ID.
// It must enforce expiry at every read. A production store must persist across
// replicas, prevent disclosure of session IDs, and implement revocation. A new
// login here does not revoke any older session or implement logout; production
// session integration must provide these operations independently.
type Sessions interface {
	Create(context.Context, Session) error
}

type Config struct {
	Issuer, ClientID, AuthorizationEndpoint, TokenEndpoint, RedirectURI string
	// SuccessPath is one fixed local absolute path, never derived from a request.
	SuccessPath                string
	TransactionTTL, SessionTTL time.Duration
}

type Handler struct {
	cfg          Config
	transactions Transactions
	exchanger    Exchanger
	verifier     IDTokenVerifier
	sessions     Sessions
	now          func() time.Time
	random       io.Reader
}

// New validates the static endpoints and explicitly required dependencies. It
// does not contact them. RedirectURI must be the externally registered callback
// and deployment must route only that path to Callback over verified HTTPS.
// The deployment must also suppress or redact callback query logging at every
// proxy and server; authorization codes and state appear in the callback URL.
func New(c Config, tx Transactions, ex Exchanger, verifier IDTokenVerifier, sessions Sessions) (*Handler, error) {
	return newHandler(c, tx, ex, verifier, sessions, time.Now, rand.Reader)
}
func newHandler(c Config, tx Transactions, ex Exchanger, verifier IDTokenVerifier, sessions Sessions, now func() time.Time, random io.Reader) (*Handler, error) {
	if !httpsURL(c.Issuer, false) || !httpsURL(c.AuthorizationEndpoint, false) || !httpsURL(c.TokenEndpoint, false) || !httpsURL(c.RedirectURI, true) || strings.TrimSpace(c.ClientID) != c.ClientID || c.ClientID == "" || len(c.ClientID) > 1024 || !localPath(c.SuccessPath) || c.TransactionTTL < time.Second || c.TransactionTTL > 15*time.Minute || c.SessionTTL < time.Second || c.SessionTTL > 24*time.Hour || nilValue(tx) || nilValue(ex) || nilValue(verifier) || nilValue(sessions) || now == nil || random == nil {
		return nil, errors.New("invalid login configuration")
	}
	issuer, clientID := verifier.Binding()
	if issuer != c.Issuer || clientID != c.ClientID {
		return nil, errors.New("login verifier binding mismatch")
	}
	return &Handler{cfg: c, transactions: tx, exchanger: ex, verifier: verifier, sessions: sessions, now: now, random: random}, nil
}
func httpsURL(s string, requirePath bool) bool {
	u, err := url.Parse(s)
	return err == nil && len(s) <= 2048 && strings.TrimSpace(s) == s && !strings.Contains(s, "#") && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && (!requirePath || (u.Path != "/" && localPath(u.EscapedPath())))
}
func nilValue(v any) bool {
	if v == nil {
		return true
	}
	r := reflect.ValueOf(v)
	switch r.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return r.IsNil()
	}
	return false
}
func localPath(s string) bool {
	u, err := url.Parse(s)
	return err == nil && len(s) <= 1024 && visible(s) && strings.HasPrefix(s, "/") && !strings.HasPrefix(s, "//") && !strings.ContainsAny(s, "\\\r\n") && u.Scheme == "" && u.Host == "" && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && u.Path == s && !strings.Contains(s, "%")
}
func randomValue(reader io.Reader) (string, error) {
	var b [32]byte
	if _, err := io.ReadFull(reader, b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}
func validRandom(v string) bool {
	b, err := base64.RawURLEncoding.DecodeString(v)
	return err == nil && len(b) == 32 && base64.RawURLEncoding.EncodeToString(b) == v
}
func digest(v string) Digest { return sha256.Sum256([]byte(v)) }
func secureHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
}
func fail(w http.ResponseWriter, status int) { w.WriteHeader(status) }
func setCookie(w http.ResponseWriter, name, value string, ttl time.Duration, now time.Time) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: int(ttl / time.Second), Expires: now.Add(ttl).UTC()})
}
func cookie(r *http.Request, name string) (string, bool, bool) {
	var v string
	count := 0
	for _, line := range r.Header.Values("Cookie") {
		for _, part := range strings.Split(line, ";") {
			k, value, ok := strings.Cut(strings.TrimSpace(part), "=")
			if strings.TrimSpace(k) == name {
				count++
				if ok && k == name {
					v = value
				}
			}
		}
	}
	return v, count == 1, count > 1
}

// presentedLoginCookies is a soft limit on cookies in this one request, not a
// per-browser concurrency limit. Concurrent initial requests may all present
// no cookies; clients may also omit cookies. Atomic store capacity and ingress
// rate limiting remain necessary to enforce production resource bounds.
func presentedLoginCookies(r *http.Request) (int, bool) {
	count, size := 0, 0
	for _, line := range r.Header.Values("Cookie") {
		size += len(line)
		if size > maxCookieHeaderBytes {
			return 0, false
		}
		for _, part := range strings.Split(line, ";") {
			name, _, _ := strings.Cut(strings.TrimSpace(part), "=")
			if strings.HasPrefix(strings.TrimSpace(name), bindingCookie) {
				count++
			}
		}
	}
	return count, true
}

func (h *Handler) ready() bool {
	if h == nil || nilValue(h.transactions) || nilValue(h.exchanger) || nilValue(h.verifier) || nilValue(h.sessions) || h.now == nil || nilValue(h.random) {
		return false
	}
	issuer, clientID := h.verifier.Binding()
	return issuer == h.cfg.Issuer && clientID == h.cfg.ClientID
}

// Start begins a new transaction. All query parameters are rejected. Each
// transaction gets its own short-lived browser-binding cookie, including when
// several tabs begin before any cookie exists. Browser cookie limits and
// eviction can still cause a login to fail closed under excessive concurrency.
func (h *Handler) Start(w http.ResponseWriter, r *http.Request) {
	secureHeaders(w)
	if !h.ready() || r == nil || r.Method != http.MethodGet || r.URL == nil || r.URL.RawQuery != "" || !emptyBody(w, r) {
		fail(w, http.StatusBadRequest)
		return
	}
	if count, ok := presentedLoginCookies(r); !ok || count >= maxPresentedLoginCookies {
		fail(w, http.StatusTooManyRequests)
		return
	}
	state, err := randomValue(h.random)
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	browser, err := randomValue(h.random)
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	nonce, err := randomValue(h.random)
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	pkce, err := randomValue(h.random)
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	now := h.now()
	transaction := Transaction{State: digest(state), Browser: digest(browser), Nonce: nonce, PKCEVerifier: pkce, ExpiresAt: now.Add(h.cfg.TransactionTTL)}
	if err = h.transactions.Create(r.Context(), transaction); err != nil || r.Context().Err() != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	setCookie(w, bindingCookie+state, browser, h.cfg.TransactionTTL, now)
	config := oauth2.Config{ClientID: h.cfg.ClientID, Endpoint: oauth2.Endpoint{AuthURL: h.cfg.AuthorizationEndpoint, TokenURL: h.cfg.TokenEndpoint}, RedirectURL: h.cfg.RedirectURI, Scopes: []string{"openid"}}
	target := config.AuthCodeURL(state, oauth2.SetAuthURLParam("nonce", nonce), oauth2.S256ChallengeOption(pkce))
	w.Header().Set("Location", target)
	w.WriteHeader(http.StatusFound)
}

// Callback consumes the bound transaction before exchanging a code. Store and
// exchange failures never restore it. No callback fields are logged or echoed.
func (h *Handler) Callback(w http.ResponseWriter, r *http.Request) {
	secureHeaders(w)
	if !h.ready() || r == nil || r.Method != http.MethodGet || r.URL == nil || len(r.URL.RawQuery) > maxQuery || !emptyBody(w, r) {
		fail(w, http.StatusBadRequest)
		return
	}
	redirect, _ := url.Parse(h.cfg.RedirectURI)
	if r.URL.EscapedPath() != redirect.EscapedPath() {
		fail(w, http.StatusBadRequest)
		return
	}
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		fail(w, http.StatusBadRequest)
		return
	}
	for k, v := range values {
		if (k != "state" && k != "code" && k != "error" && k != "error_description" && k != "error_uri" && k != "iss") || len(v) != 1 || len(v[0]) > maxCredential {
			fail(w, http.StatusBadRequest)
			return
		}
	}
	state := values.Get("state")
	code, hasCode := values["code"]
	providerError, hasError := values["error"]
	if !validRandom(state) || hasCode == hasError || (hasCode && !visible(code[0])) || (hasError && !visible(providerError[0])) || (!hasError && (values.Has("error_description") || values.Has("error_uri"))) || (values.Has("iss") && values.Get("iss") != h.cfg.Issuer) {
		fail(w, http.StatusBadRequest)
		return
	}
	cookieName := bindingCookie + state
	browser, present, duplicate := cookie(r, cookieName)
	if !present || duplicate || !validRandom(browser) {
		fail(w, http.StatusBadRequest)
		return
	}
	stateHash, browserHash := digest(state), digest(browser)
	tx, err := h.transactions.Consume(r.Context(), stateHash, browserHash)
	if err != nil {
		if err == ErrTransactionNotFound {
			fail(w, http.StatusBadRequest)
		} else {
			fail(w, http.StatusServiceUnavailable)
		}
		return
	}
	if tx.State != stateHash || tx.Browser != browserHash {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	// The matching transaction was consumed, so its cookie can never be used
	// again. Clear only this transaction's cookie even when later steps fail.
	http.SetCookie(w, &http.Cookie{Name: cookieName, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: -1, Expires: time.Unix(1, 0).UTC()})
	if r.Context().Err() != nil || !h.now().Before(tx.ExpiresAt) || !validRandom(tx.Nonce) || !validRandom(tx.PKCEVerifier) {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	if hasError {
		fail(w, http.StatusBadRequest)
		return
	}
	token, err := h.exchanger.Exchange(r.Context(), ExchangeRequest{TokenEndpoint: h.cfg.TokenEndpoint, ClientID: h.cfg.ClientID, RedirectURI: h.cfg.RedirectURI, Code: code[0], PKCEVerifier: tx.PKCEVerifier})
	if err != nil || r.Context().Err() != nil || token == "" || len(token) > 64<<10 {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	identity, err := h.verifier.Verify(r.Context(), token, tx.Nonce)
	if err != nil || r.Context().Err() != nil || !h.now().Before(tx.ExpiresAt) || !h.ready() || identity.Issuer != h.cfg.Issuer || identity.ClientID != h.cfg.ClientID || strings.TrimSpace(identity.Subject) != identity.Subject || identity.Subject == "" {
		fail(w, http.StatusUnauthorized)
		return
	}
	sessionID, err := randomValue(h.random)
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	now := h.now()
	if err = h.sessions.Create(r.Context(), Session{ID: digest(sessionID), Identity: identity, ExpiresAt: now.Add(h.cfg.SessionTTL)}); err != nil || r.Context().Err() != nil || !h.now().Before(tx.ExpiresAt) {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	setCookie(w, sessionCookie, sessionID, h.cfg.SessionTTL, now)
	w.Header().Set("Location", h.cfg.SuccessPath)
	w.WriteHeader(http.StatusSeeOther)
}
func visible(s string) bool {
	if s == "" || len(s) > maxCredential {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// emptyBody probes at most one byte when the HTTP server can enforce a read
// deadline, including HTTP/2 streams whose length is unknown.
func emptyBody(w http.ResponseWriter, r *http.Request) bool {
	if r.ContentLength > 0 {
		return false
	}
	if r.Body == nil || r.Body == http.NoBody {
		return true
	}
	deadline := time.Now().Add(time.Second)
	if d, ok := r.Context().Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	c := http.NewResponseController(w)
	if err := c.SetReadDeadline(deadline); err != nil {
		return false
	}
	defer func() { _ = c.SetReadDeadline(time.Time{}) }()
	var b [1]byte
	n, err := r.Body.Read(b[:])
	return n == 0 && err == io.EOF
}
