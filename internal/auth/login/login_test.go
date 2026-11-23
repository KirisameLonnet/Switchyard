package login

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	oidc "switchyard/internal/auth/oidc"
)

const testIssuer = "https://issuer.test"

func testConfig() Config {
	return Config{Issuer: testIssuer, ClientID: "client", AuthorizationEndpoint: "https://issuer.test/authorize", TokenEndpoint: "https://issuer.test/token", RedirectURI: "https://app.test/callback", SuccessPath: "/roles", TransactionTTL: 5 * time.Minute, SessionTTL: time.Hour}
}

type testTransactions struct {
	mu                    sync.Mutex
	entries               map[Digest]Transaction
	createErr, consumeErr error
	now                   func() time.Time
	capacity              int
}

func (t *testTransactions) Create(_ context.Context, v Transaction) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.createErr != nil {
		return t.createErr
	}
	if t.capacity > 0 {
		for id, tx := range t.entries {
			if !t.now().Before(tx.ExpiresAt) {
				delete(t.entries, id)
			}
		}
		if len(t.entries) >= t.capacity {
			return errors.New("capacity exhausted")
		}
	}
	if _, ok := t.entries[v.State]; ok {
		return errors.New("collision")
	}
	t.entries[v.State] = v
	return nil
}
func (t *testTransactions) Consume(_ context.Context, s, b Digest) (Transaction, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.consumeErr != nil {
		return Transaction{}, t.consumeErr
	}
	v, ok := t.entries[s]
	if !ok || v.Browser != b || !t.now().Before(v.ExpiresAt) {
		return Transaction{}, ErrTransactionNotFound
	}
	delete(t.entries, s)
	return v, nil
}

type testSessions struct {
	mu       sync.Mutex
	entries  map[Digest]Session
	err      error
	onCreate func()
}

func (s *testSessions) Create(_ context.Context, v Session) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	if s.onCreate != nil {
		s.onCreate()
	}
	if _, ok := s.entries[v.ID]; ok {
		return errors.New("collision")
	}
	s.entries[v.ID] = v
	return nil
}

type exchangeFunc func(context.Context, ExchangeRequest) (string, error)

func (f exchangeFunc) Exchange(c context.Context, r ExchangeRequest) (string, error) { return f(c, r) }

type verifyFunc func(context.Context, string, string) (oidc.Identity, error)

func (f verifyFunc) Verify(c context.Context, t, n string) (oidc.Identity, error) { return f(c, t, n) }
func (f verifyFunc) Binding() (string, string)                                    { return testIssuer, "client" }

type fixture struct {
	handler  *Handler
	tx       *testTransactions
	sessions *testSessions
	now      time.Time
}

func newFixture(t *testing.T, ex Exchanger, verify IDTokenVerifier) *fixture {
	t.Helper()
	f := &fixture{tx: &testTransactions{entries: map[Digest]Transaction{}}, sessions: &testSessions{entries: map[Digest]Session{}}, now: time.Now().UTC().Truncate(time.Second)}
	f.tx.now = func() time.Time { return f.now }
	if ex == nil {
		ex = exchangeFunc(func(context.Context, ExchangeRequest) (string, error) { return "fake-id-token", nil })
	}
	if verify == nil {
		verify = verifyFunc(func(context.Context, string, string) (oidc.Identity, error) {
			return oidc.Identity{Issuer: testIssuer, Subject: "user", ClientID: "client"}, nil
		})
	}
	var err error
	f.handler, err = newHandler(testConfig(), f.tx, ex, verify, f.sessions, func() time.Time { return f.now }, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return f
}
func start(t *testing.T, h *Handler, browser *http.Cookie) (url.Values, *http.Cookie) {
	t.Helper()
	req := httptest.NewRequest("GET", "https://app.test/start", nil)
	if browser != nil {
		req.AddCookie(browser)
	}
	w := httptest.NewRecorder()
	h.Start(w, req)
	if w.Code != http.StatusFound {
		t.Fatalf("start status %d", w.Code)
	}
	u, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	var binding *http.Cookie
	for _, c := range w.Result().Cookies() {
		if strings.HasPrefix(c.Name, bindingCookie) {
			binding = c
		}
	}
	if binding == nil {
		t.Fatal("no binding cookie")
	}
	return u.Query(), binding
}
func callback(h *Handler, values url.Values, browser *http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "https://app.test/callback?"+values.Encode(), nil)
	if browser != nil {
		r.AddCookie(browser)
	}
	w := httptest.NewRecorder()
	h.Callback(w, r)
	return w
}
func values(state string) url.Values {
	return url.Values{"state": {state}, "code": {"sensitive-auth-code"}}
}
func assertHeaders(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatal("missing security headers")
	}
}

func issuedSession(w *httptest.ResponseRecorder) bool {
	for _, c := range w.Result().Cookies() {
		if c.Name == sessionCookie && c.MaxAge >= 0 {
			return true
		}
	}
	return false
}
func assertOnlyBindingCleared(t *testing.T, w *httptest.ResponseRecorder, binding *http.Cookie) {
	t.Helper()
	cs := w.Result().Cookies()
	if len(cs) != 1 || cs[0].Name != binding.Name || cs[0].MaxAge >= 0 || !cs[0].Secure || !cs[0].HttpOnly || cs[0].Path != "/" {
		t.Fatal("failed to clear only consumed binding cookie")
	}
}

func TestFlowAndRealVerifier(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := oidc.New(oidc.Config{Issuer: testIssuer, ClientID: "client", Algorithms: []string{"EdDSA"}, PublicKeys: [][]byte{der}})
	if err != nil {
		t.Fatal(err)
	}
	var expectedNonce, expectedChallenge string
	ex := exchangeFunc(func(_ context.Context, r ExchangeRequest) (string, error) {
		if r.TokenEndpoint != "https://issuer.test/token" || r.ClientID != "client" || r.RedirectURI != "https://app.test/callback" || r.Code != "sensitive-auth-code" {
			t.Error("wrong fixed exchange configuration")
		}
		hashed := sha256.Sum256([]byte(r.PKCEVerifier))
		if base64.RawURLEncoding.EncodeToString(hashed[:]) != expectedChallenge {
			t.Error("PKCE mismatch")
		}
		b, _ := json.Marshal(map[string]any{"iss": testIssuer, "sub": "user", "aud": "client", "iat": time.Now().Unix() - 1, "exp": time.Now().Unix() + 60, "nonce": expectedNonce})
		signer, e := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: priv}, nil)
		if e != nil {
			t.Fatal(e)
		}
		signed, e := signer.Sign(b)
		if e != nil {
			t.Fatal(e)
		}
		raw, e := signed.CompactSerialize()
		if e != nil {
			t.Fatal(e)
		}
		return raw, nil
	})
	f := newFixture(t, ex, verifier)
	q, browser := start(t, f.handler, nil)
	expectedNonce = q.Get("nonce")
	expectedChallenge = q.Get("code_challenge")
	if q.Get("response_type") != "code" || q.Get("scope") != "openid" || q.Get("code_challenge_method") != "S256" || q.Get("redirect_uri") != "https://app.test/callback" || !validRandom(q.Get("state")) || !validRandom(expectedNonce) || q.Get("state") == expectedNonce {
		t.Fatal("invalid authorization request")
	}
	if !browser.Secure || !browser.HttpOnly || browser.Path != "/" || browser.Domain != "" || browser.SameSite != http.SameSiteLaxMode {
		t.Fatal("invalid binding cookie")
	}
	w := callback(f.handler, values(q.Get("state")), browser)
	assertHeaders(t, w)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/roles" {
		t.Fatalf("callback status %d", w.Code)
	}
	cs := w.Result().Cookies()
	var session *http.Cookie
	cleared := false
	for _, c := range cs {
		if c.Name == sessionCookie {
			session = c
		}
		if c.Name == browser.Name && c.MaxAge < 0 {
			cleared = true
		}
	}
	if session == nil || !cleared || !validRandom(session.Value) || !session.Secure || !session.HttpOnly || session.SameSite != http.SameSiteLaxMode || session.Value == browser.Value {
		t.Fatal("invalid session cookie")
	}
	if strings.Contains(w.Body.String(), "sensitive-auth-code") || strings.Contains(w.Header().Get("Location"), "sensitive-auth-code") {
		t.Fatal("credential echoed")
	}
	s := f.sessions.entries[digest(session.Value)]
	if s.Identity != (oidc.Identity{Issuer: testIssuer, Subject: "user", ClientID: "client"}) {
		t.Fatal("wrong stored identity")
	}
	if replay := callback(f.handler, values(q.Get("state")), browser); replay.Code != http.StatusBadRequest {
		t.Fatal("replay accepted")
	}
}

func TestBrowserBindingAndConcurrentConsume(t *testing.T) {
	var mu sync.Mutex
	exchanges := 0
	ex := exchangeFunc(func(context.Context, ExchangeRequest) (string, error) {
		mu.Lock()
		exchanges++
		mu.Unlock()
		return "token", nil
	})
	f := newFixture(t, ex, nil)
	q, browser := start(t, f.handler, nil)
	_, other := start(t, f.handler, nil)
	other.Name = browser.Name
	if w := callback(f.handler, values(q.Get("state")), other); w.Code != http.StatusBadRequest {
		t.Fatal("other browser accepted")
	}
	const n = 16
	codes := make(chan int, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); codes <- callback(f.handler, values(q.Get("state")), browser).Code }()
	}
	wg.Wait()
	close(codes)
	successes := 0
	for c := range codes {
		if c == http.StatusSeeOther {
			successes++
		} else if c != http.StatusBadRequest {
			t.Fatalf("unexpected status %d", c)
		}
	}
	if successes != 1 || exchanges != 1 {
		t.Fatalf("successes=%d exchanges=%d", successes, exchanges)
	}
}
func TestParallelTabs(t *testing.T) {
	f := newFixture(t, nil, nil)
	a, browser := start(t, f.handler, nil)
	b, browser2 := start(t, f.handler, browser)
	if browser.Value == browser2.Value || browser.Name == browser2.Name {
		t.Fatal("transactions share a binding cookie")
	}
	for _, item := range []struct {
		q url.Values
		c *http.Cookie
	}{{a, browser}, {b, browser2}} {
		if w := callback(f.handler, values(item.q.Get("state")), item.c); w.Code != http.StatusSeeOther {
			t.Fatal("parallel tab failed")
		}
	}
}

func TestConcurrentFirstStartsWithoutCookies(t *testing.T) {
	f := newFixture(t, nil, nil)
	results := make(chan *httptest.ResponseRecorder, 2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := httptest.NewRecorder()
			f.handler.Start(w, httptest.NewRequest("GET", "https://app.test/start", nil))
			results <- w
		}()
	}
	wg.Wait()
	close(results)
	type flow struct {
		state   string
		binding *http.Cookie
	}
	var flows []flow
	for w := range results {
		if w.Code != http.StatusFound {
			t.Fatalf("start status %d", w.Code)
		}
		u, err := url.Parse(w.Header().Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		cookies := w.Result().Cookies()
		if len(cookies) != 1 {
			t.Fatal("missing binding")
		}
		flows = append(flows, flow{u.Query().Get("state"), cookies[0]})
	}
	if flows[0].binding.Name == flows[1].binding.Name || flows[0].binding.Value == flows[1].binding.Value {
		t.Fatal("concurrent starts share binding")
	}
	for _, f0 := range flows {
		r := httptest.NewRequest("GET", "https://app.test/callback?"+values(f0.state).Encode(), nil)
		for _, f1 := range flows {
			r.AddCookie(f1.binding)
		}
		w := httptest.NewRecorder()
		f.handler.Callback(w, r)
		if w.Code != http.StatusSeeOther {
			t.Fatalf("concurrent callback status %d", w.Code)
		}
	}
}

func TestAtomicCapacityExhaustionAndExpiry(t *testing.T) {
	f := newFixture(t, nil, nil)
	f.tx.capacity = 2
	const attempts = 16
	results := make(chan *httptest.ResponseRecorder, attempts)
	var wg sync.WaitGroup
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := httptest.NewRecorder()
			f.handler.Start(w, httptest.NewRequest("GET", "https://app.test/start", nil))
			results <- w
		}()
	}
	wg.Wait()
	close(results)
	succeeded := 0
	for w := range results {
		if w.Code == http.StatusFound {
			succeeded++
			continue
		}
		if w.Code != http.StatusServiceUnavailable || w.Header().Get("Location") != "" || len(w.Result().Cookies()) != 0 {
			t.Fatal("capacity exhaustion issued redirect or cookie")
		}
	}
	if succeeded != f.tx.capacity || len(f.tx.entries) != f.tx.capacity {
		t.Fatalf("capacity exceeded: %d", succeeded)
	}
	f.now = f.now.Add(f.handler.cfg.TransactionTTL)
	w := httptest.NewRecorder()
	f.handler.Start(w, httptest.NewRequest("GET", "https://app.test/start", nil))
	if w.Code != http.StatusFound || len(f.tx.entries) != 1 {
		t.Fatal("expired entries were not reclaimed")
	}
}

func TestPresentedLoginCookieSoftLimit(t *testing.T) {
	f := newFixture(t, nil, nil)
	req := httptest.NewRequest("GET", "https://app.test/start", nil)
	for i := 0; i < maxPresentedLoginCookies; i++ {
		req.AddCookie(&http.Cookie{Name: bindingCookie + strings.Repeat("A", i+1), Value: "x"})
	}
	w := httptest.NewRecorder()
	f.handler.Start(w, req)
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Location") != "" || len(w.Result().Cookies()) != 0 || len(f.tx.entries) != 0 {
		t.Fatal("browser cookie limit not enforced")
	}
	req = httptest.NewRequest("GET", "https://app.test/start", nil)
	req.Header.Add("Cookie", strings.Repeat("x", maxCookieHeaderBytes+1))
	w = httptest.NewRecorder()
	f.handler.Start(w, req)
	if w.Code != http.StatusTooManyRequests || len(w.Result().Cookies()) != 0 {
		t.Fatal("oversize Cookie accepted")
	}
}

func TestRepeatedProviderCancellationClearsOnlyItsOwnCookie(t *testing.T) {
	f := newFixture(t, nil, nil)
	other, otherBinding := start(t, f.handler, nil)
	for i := 0; i < maxPresentedLoginCookies+2; i++ {
		q, binding := start(t, f.handler, otherBinding)
		v := url.Values{"state": {q.Get("state")}, "error": {"access_denied"}}
		r := httptest.NewRequest("GET", "https://app.test/callback?"+v.Encode(), nil)
		r.AddCookie(otherBinding)
		r.AddCookie(binding)
		w := httptest.NewRecorder()
		f.handler.Callback(w, r)
		if w.Code != http.StatusBadRequest {
			t.Fatal("unexpected cancellation status")
		}
		assertOnlyBindingCleared(t, w, binding)
	}
	if w := callback(f.handler, values(other.Get("state")), otherBinding); w.Code != http.StatusSeeOther {
		t.Fatal("unrelated binding was affected")
	}
}
func TestFailuresClosed(t *testing.T) {
	tests := []struct {
		name   string
		change func(*fixture)
		want   int
	}{
		{"expired", func(f *fixture) { f.now = f.now.Add(f.handler.cfg.TransactionTTL) }, http.StatusBadRequest},
		{"consume unavailable", func(f *fixture) { f.tx.consumeErr = errors.New("secret backend detail") }, http.StatusServiceUnavailable},
		{"session unavailable", func(f *fixture) { f.sessions.err = errors.New("secret backend detail") }, http.StatusServiceUnavailable},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, nil, nil)
			q, browser := start(t, f.handler, nil)
			tc.change(f)
			w := callback(f.handler, values(q.Get("state")), browser)
			assertHeaders(t, w)
			if w.Code != tc.want || issuedSession(w) || strings.Contains(w.Body.String(), "secret") {
				t.Fatalf("failure status %d", w.Code)
			}
		})
	}
	t.Run("exchange failure consumes state", func(t *testing.T) {
		f := newFixture(t, exchangeFunc(func(context.Context, ExchangeRequest) (string, error) { return "", errors.New("secret token") }), nil)
		q, b := start(t, f.handler, nil)
		w := callback(f.handler, values(q.Get("state")), b)
		if w.Code != 503 || issuedSession(w) || strings.Contains(w.Body.String(), "secret") {
			t.Fatal("exchange failure leaked or opened")
		}
		assertOnlyBindingCleared(t, w, b)
		if callback(f.handler, values(q.Get("state")), b).Code != 400 {
			t.Fatal("state restored")
		}
	})
	t.Run("invalid verified identity", func(t *testing.T) {
		f := newFixture(t, nil, verifyFunc(func(context.Context, string, string) (oidc.Identity, error) {
			return oidc.Identity{Issuer: "other", Subject: "user", ClientID: "client"}, nil
		}))
		q, b := start(t, f.handler, nil)
		w := callback(f.handler, values(q.Get("state")), b)
		if w.Code != 401 || issuedSession(w) {
			t.Fatal("invalid identity accepted")
		}
	})
	t.Run("verified identity wrong audience", func(t *testing.T) {
		f := newFixture(t, nil, verifyFunc(func(context.Context, string, string) (oidc.Identity, error) {
			return oidc.Identity{Issuer: testIssuer, Subject: "user", ClientID: "client-b"}, nil
		}))
		q, b := start(t, f.handler, nil)
		w := callback(f.handler, values(q.Get("state")), b)
		if w.Code != http.StatusUnauthorized || issuedSession(w) {
			t.Fatal("different token audience accepted")
		}
	})
	t.Run("expiry during exchange", func(t *testing.T) {
		var f *fixture
		ex := exchangeFunc(func(context.Context, ExchangeRequest) (string, error) {
			f.now = f.now.Add(f.handler.cfg.TransactionTTL)
			return "token", nil
		})
		f = newFixture(t, ex, nil)
		q, b := start(t, f.handler, nil)
		w := callback(f.handler, values(q.Get("state")), b)
		if w.Code == http.StatusSeeOther || issuedSession(w) {
			t.Fatal("expired transaction issued session")
		}
	})
	t.Run("expiry during session storage", func(t *testing.T) {
		f := newFixture(t, nil, nil)
		q, b := start(t, f.handler, nil)
		f.sessions.onCreate = func() { f.now = f.now.Add(f.handler.cfg.TransactionTTL) }
		w := callback(f.handler, values(q.Get("state")), b)
		if w.Code == http.StatusSeeOther || issuedSession(w) {
			t.Fatal("expired transaction issued cookie")
		}
	})
	t.Run("provider error consumes state without reflecting details", func(t *testing.T) {
		f := newFixture(t, nil, nil)
		q, b := start(t, f.handler, nil)
		state := q.Get("state")
		w := callback(f.handler, url.Values{"state": {state}, "error": {"access_denied"}, "error_description": {"sensitive"}}, b)
		if w.Code != http.StatusBadRequest || strings.Contains(w.Body.String(), "sensitive") {
			t.Fatal("provider error leaked or opened")
		}
		assertOnlyBindingCleared(t, w, b)
		if w = callback(f.handler, values(state), b); w.Code != http.StatusBadRequest {
			t.Fatal("error transaction not consumed")
		}
	})
	t.Run("canceled request fails closed", func(t *testing.T) {
		f := newFixture(t, nil, nil)
		q, b := start(t, f.handler, nil)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		r := httptest.NewRequest("GET", "https://app.test/callback?"+values(q.Get("state")).Encode(), nil).WithContext(ctx)
		r.AddCookie(b)
		w := httptest.NewRecorder()
		f.handler.Callback(w, r)
		if w.Code == http.StatusSeeOther || issuedSession(w) {
			t.Fatal("canceled request issued session")
		}
	})
}

func TestRejectVerifierBoundToDifferentClientWithRealSignedToken(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := oidc.New(oidc.Config{Issuer: testIssuer, ClientID: "client-b", Algorithms: []string{"EdDSA"}, PublicKeys: [][]byte{der}})
	if err != nil {
		t.Fatal(err)
	}
	claims, err := json.Marshal(map[string]any{"iss": testIssuer, "sub": "user", "aud": "client-b", "iat": time.Now().Unix() - 1, "exp": time.Now().Unix() + 60, "nonce": "bound-nonce"})
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: priv}, nil)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signer.Sign(claims)
	if err != nil {
		t.Fatal(err)
	}
	token, err := signed.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	identity, err := verifier.Verify(context.Background(), token, "bound-nonce")
	if err != nil || identity.ClientID != "client-b" {
		t.Fatal("valid client-b token did not verify")
	}
	f := newFixture(t, nil, nil)
	if _, err = New(testConfig(), f.tx, f.handler.exchanger, verifier, f.sessions); err == nil {
		t.Fatal("client-b verifier accepted for client-a login")
	}
}

func TestCallbackRejectsAmbiguity(t *testing.T) {
	f := newFixture(t, nil, nil)
	q, b := start(t, f.handler, nil)
	good := q.Get("state")
	cases := []url.Values{
		{"state": {good, good}, "code": {"code"}}, {"state": {good}, "code": {"code", "code"}}, {"state": {good}, "code": {"code"}, "error": {"fail"}}, {"state": {good}, "code": {"code"}, "unknown": {"x"}}, {"state": {good}, "code": {"code"}, "iss": {"https://wrong.test"}}, {"state": {good}, "code": {""}},
	}
	for _, v := range cases {
		if w := callback(f.handler, v, b); w.Code != 400 {
			t.Fatal("ambiguous query accepted")
		}
	}
	req := httptest.NewRequest("GET", "https://app.test/callback?"+values(good).Encode(), nil)
	req.Header.Add("Cookie", b.Name+"="+b.Value+"; "+b.Name+"=\"invalid value\"")
	w := httptest.NewRecorder()
	f.handler.Callback(w, req)
	if w.Code != 400 {
		t.Fatal("duplicate cookie accepted")
	}
	if w = callback(f.handler, values(good), b); w.Code != 303 {
		t.Fatal("invalid request consumed transaction")
	}
}
func TestConfigurationAndHTTP(t *testing.T) {
	tx := &testTransactions{entries: map[Digest]Transaction{}}
	ss := &testSessions{entries: map[Digest]Session{}}
	ex := exchangeFunc(func(context.Context, ExchangeRequest) (string, error) { return "token", nil })
	vf := verifyFunc(func(context.Context, string, string) (oidc.Identity, error) {
		return oidc.Identity{Issuer: testIssuer, Subject: "user", ClientID: "client"}, nil
	})
	for _, edit := range []func(*Config){func(c *Config) { c.SuccessPath = "//evil.test" }, func(c *Config) { c.SuccessPath = "/%2f/evil" }, func(c *Config) { c.AuthorizationEndpoint = "https://issuer.test/a?state=x" }, func(c *Config) { c.RedirectURI = "http://app.test/callback" }, func(c *Config) { c.SessionTTL = 0 }} {
		c := testConfig()
		edit(&c)
		if _, err := New(c, tx, ex, vf, ss); err == nil {
			t.Fatal("unsafe config accepted")
		}
	}
	f := newFixture(t, nil, nil)
	mux := http.NewServeMux()
	mux.HandleFunc("/start", f.handler.Start)
	mux.HandleFunc("/callback", f.handler.Callback)
	server := httptest.NewTLSServer(mux)
	defer server.Close()
	client := server.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := client.Get(server.URL + "/start")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 302 {
		t.Fatalf("real HTTP start %d", res.StatusCode)
	}
	q, err := url.Parse(res.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	cookies := res.Cookies()
	if len(cookies) != 1 {
		t.Fatal("missing binding cookie")
	}
	req, err := http.NewRequest("GET", server.URL+"/callback?"+values(q.Query().Get("state")).Encode(), strings.NewReader("x"))
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(cookies[0])
	res, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, res.Body)
	res.Body.Close()
	if res.StatusCode != 400 {
		t.Fatal("body accepted")
	}
	req, err = http.NewRequest("GET", server.URL+"/callback?"+values(q.Query().Get("state")).Encode(), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(cookies[0])
	res, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 303 {
		t.Fatalf("real HTTP callback %d", res.StatusCode)
	}
}

func TestHTTP2EmptyAndStreamingBody(t *testing.T) {
	f := newFixture(t, nil, nil)
	mux := http.NewServeMux()
	mux.HandleFunc("/callback", f.handler.Callback)
	server := httptest.NewUnstartedServer(mux)
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	client := server.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	q, b := start(t, f.handler, nil)
	requestURL := server.URL + "/callback?" + values(q.Get("state")).Encode()
	req, err := http.NewRequest("GET", requestURL, io.NopCloser(strings.NewReader("payload")))
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = -1
	req.AddCookie(b)
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.ProtoMajor != 2 || res.StatusCode != http.StatusBadRequest {
		t.Fatalf("HTTP/2 body: protocol %s status %d", res.Proto, res.StatusCode)
	}
	req, err = http.NewRequest("GET", requestURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(b)
	res, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.ProtoMajor != 2 || res.StatusCode != http.StatusSeeOther {
		t.Fatalf("HTTP/2 empty: protocol %s status %d", res.Proto, res.StatusCode)
	}
}
