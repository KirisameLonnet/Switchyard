package exchange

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
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"switchyard/internal/auth/login"
	"switchyard/internal/auth/oidc"
)

const integrationIssuer = "https://issuer.invalid"
const integrationClient = "integration-client"
const integrationRedirect = "https://app.invalid/callback"
const integrationCode = "local-test-code"

type integrationTransactions struct {
	mu   sync.Mutex
	rows map[login.Digest]login.Transaction
}

func (s *integrationTransactions) Create(_ context.Context, tx login.Transaction) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.rows[tx.State]; ok || len(s.rows) >= 4 {
		return errors.New("fake transaction rejected")
	}
	s.rows[tx.State] = tx
	return nil
}
func (s *integrationTransactions) Consume(_ context.Context, state, browser login.Digest) (login.Transaction, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, ok := s.rows[state]
	if !ok || tx.Browser != browser || !time.Now().Before(tx.ExpiresAt) {
		return login.Transaction{}, login.ErrTransactionNotFound
	}
	delete(s.rows, state)
	return tx, nil
}

type integrationSessions struct {
	mu   sync.Mutex
	rows map[login.Digest]login.Session
}

func (s *integrationSessions) Create(_ context.Context, v login.Session) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.rows[v.ID]; ok || len(s.rows) >= 4 {
		return errors.New("fake session rejected")
	}
	s.rows[v.ID] = v
	return nil
}
func (s *integrationSessions) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.rows)
}

func (s *integrationSessions) read(id login.Digest) (login.Session, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.rows[id]
	return v, ok
}

type integrationProvider struct {
	mu                     sync.Mutex
	nonce, challenge, mode string
	calls                  int
	requestValid           bool
	key                    ed25519.PrivateKey
	otherKey               ed25519.PrivateKey
}

func (p *integrationProvider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	if r.ParseForm() != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	hash := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	p.requestValid = r.Method == http.MethodPost && r.URL.Path == "/token" && r.PostForm.Get("grant_type") == "authorization_code" && r.PostForm.Get("client_id") == integrationClient && r.PostForm.Get("redirect_uri") == integrationRedirect && r.PostForm.Get("code") == integrationCode && base64.RawURLEncoding.EncodeToString(hash[:]) == p.challenge
	if !p.requestValid {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	nonce, audience, key := p.nonce, integrationClient, p.key
	switch p.mode {
	case "wrong-nonce":
		nonce = "different-nonce"
	case "wrong-audience":
		audience = "different-client"
	case "wrong-signature":
		key = p.otherKey
	case "redirect":
		w.Header().Set("Location", "https://127.0.0.1:1/should-not-connect")
		w.WriteHeader(http.StatusTemporaryRedirect)
		return
	}
	now := time.Now().Unix()
	claims, err := json.Marshal(map[string]any{"iss": integrationIssuer, "sub": "integration-user", "aud": audience, "nonce": nonce, "iat": now - 1, "exp": now + 60})
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: key}, nil)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	signed, err := signer.Sign(claims)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	token, err := signed.CompactSerialize()
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"id_token": token})
}

func (p *integrationProvider) set(nonce, challenge, mode string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.nonce, p.challenge, p.mode = nonce, challenge, mode
}
func (p *integrationProvider) observed() (int, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls, p.requestValid
}

type integrationFixture struct {
	handler   *login.Handler
	exchanger *Exchanger
	provider  *integrationProvider
	server    *httptest.Server
	sessions  *integrationSessions
}

func integrationSetup(t *testing.T, trustedTLS bool) *integrationFixture {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, other, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := oidc.New(oidc.Config{Issuer: integrationIssuer, ClientID: integrationClient, Algorithms: []string{"EdDSA"}, PublicKeys: [][]byte{der}})
	if err != nil {
		t.Fatal(err)
	}
	provider := &integrationProvider{key: key, otherKey: other}
	server := httptest.NewUnstartedServer(provider)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	host, _, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		server.Close()
		t.Fatal("test listener is not loopback")
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	if trustedTLS {
		roots.AddCert(server.Certificate())
	}
	exchanger, err := newExchanger(Config{TokenEndpoint: server.URL + "/token", ClientID: integrationClient, RedirectURI: integrationRedirect, Authentication: AuthenticationNone}, roots)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(exchanger.client.CloseIdleConnections)
	tx := &integrationTransactions{rows: make(map[login.Digest]login.Transaction)}
	sessions := &integrationSessions{rows: make(map[login.Digest]login.Session)}
	handler, err := login.New(login.Config{Issuer: integrationIssuer, ClientID: integrationClient, AuthorizationEndpoint: integrationIssuer + "/authorize", TokenEndpoint: server.URL + "/token", RedirectURI: integrationRedirect, SuccessPath: "/roles", TransactionTTL: time.Minute, SessionTTL: time.Hour}, tx, exchanger, verifier, sessions)
	if err != nil {
		t.Fatal(err)
	}
	return &integrationFixture{handler: handler, exchanger: exchanger, provider: provider, server: server, sessions: sessions}
}

func integrationStart(t *testing.T, f *integrationFixture, mode string) (string, *http.Cookie) {
	t.Helper()
	w := httptest.NewRecorder()
	f.handler.Start(w, httptest.NewRequest(http.MethodGet, "https://app.invalid/start", nil))
	if w.Code != http.StatusFound {
		t.Fatalf("unexpected start status %d", w.Code)
	}
	location, err := url.Parse(w.Header().Get("Location"))
	if err != nil || location.Scheme != "https" || location.Host != "issuer.invalid" {
		t.Fatal("invalid authorization endpoint")
	}
	q := location.Query()
	if q.Get("client_id") != integrationClient || q.Get("redirect_uri") != integrationRedirect || q.Get("code_challenge_method") != "S256" || q.Get("state") == "" || q.Get("nonce") == "" || q.Get("code_challenge") == "" {
		t.Fatal("invalid authorization parameters")
	}
	f.provider.set(q.Get("nonce"), q.Get("code_challenge"), mode)
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || !strings.HasPrefix(cookies[0].Name, "__Host-switchyard-login-") || !cookies[0].Secure || !cookies[0].HttpOnly {
		t.Fatal("invalid binding cookie")
	}
	return q.Get("state"), cookies[0]
}

func integrationCallback(f *integrationFixture, state string, cookie *http.Cookie) *httptest.ResponseRecorder {
	q := url.Values{"state": {state}, "code": {integrationCode}}
	req := httptest.NewRequest(http.MethodGet, integrationRedirect+"?"+q.Encode(), nil)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	f.handler.Callback(w, req)
	return w
}

func TestLocalLoginExchangeOIDCIntegration(t *testing.T) {
	for _, tc := range []struct {
		name, mode              string
		trusted                 bool
		status, calls, sessions int
	}{
		{"success", "", true, http.StatusSeeOther, 1, 1},
		{"nonce", "wrong-nonce", true, http.StatusUnauthorized, 1, 0},
		{"audience", "wrong-audience", true, http.StatusUnauthorized, 1, 0},
		{"signature", "wrong-signature", true, http.StatusUnauthorized, 1, 0},
		{"untrusted TLS", "", false, http.StatusServiceUnavailable, 0, 0},
		{"redirect", "redirect", true, http.StatusServiceUnavailable, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := integrationSetup(t, tc.trusted)
			state, cookie := integrationStart(t, f, tc.mode)
			w := integrationCallback(f, state, cookie)
			calls, valid := f.provider.observed()
			if w.Code != tc.status || calls != tc.calls || f.sessions.count() != tc.sessions || (calls > 0 && !valid) {
				t.Fatalf("unexpected login outcome: status=%d calls=%d sessions=%d", w.Code, calls, f.sessions.count())
			}
			var bindingCleared, sessionIssued bool
			for _, c := range w.Result().Cookies() {
				bindingCleared = bindingCleared || (c.Name == cookie.Name && c.MaxAge < 0)
				sessionIssued = sessionIssued || (c.Name == "__Host-switchyard-session" && c.MaxAge > 0 && c.Secure && c.HttpOnly)
				if c.Name == "__Host-switchyard-session" && c.MaxAge > 0 {
					id := login.Digest(sha256.Sum256([]byte(c.Value)))
					stored, found := f.sessions.read(id)
					if !found || stored.Identity != (oidc.Identity{Issuer: integrationIssuer, Subject: "integration-user", ClientID: integrationClient}) {
						t.Fatal("session was not bound to verified identity and cookie digest")
					}
				}
			}
			if !bindingCleared || sessionIssued != (tc.sessions == 1) {
				t.Fatal("unexpected cookie outcome")
			}
			if strings.Contains(w.Body.String(), integrationCode) {
				t.Fatal("credential echoed")
			}
			replay := integrationCallback(f, state, cookie)
			callsAfter, _ := f.provider.observed()
			if replay.Code != http.StatusBadRequest || callsAfter != calls || f.sessions.count() != tc.sessions {
				t.Fatal("consumed transaction replayed")
			}
		})
	}
}

func TestLocalExchangeRejectsMismatchedPinnedParameters(t *testing.T) {
	f := integrationSetup(t, true)
	good := login.ExchangeRequest{TokenEndpoint: f.server.URL + "/token", ClientID: integrationClient, RedirectURI: integrationRedirect, Code: integrationCode, PKCEVerifier: strings.Repeat("a", 43)}
	for _, change := range []func(*login.ExchangeRequest){
		func(r *login.ExchangeRequest) { r.TokenEndpoint += "/other" },
		func(r *login.ExchangeRequest) { r.ClientID = "wrong-client" },
		func(r *login.ExchangeRequest) { r.RedirectURI = "https://app.invalid/other" },
		func(r *login.ExchangeRequest) { r.PKCEVerifier = "bad" },
	} {
		request := good
		change(&request)
		if token, err := f.exchanger.Exchange(context.Background(), request); token != "" || err != ErrExchange {
			t.Fatal("mismatched exchange accepted")
		}
	}
	if count, _ := f.provider.observed(); count != 0 {
		t.Fatal("mismatched exchange contacted server")
	}
	other := sha256.Sum256([]byte(strings.Repeat("b", 43)))
	f.provider.set("irrelevant", base64.RawURLEncoding.EncodeToString(other[:]), "")
	if token, err := f.exchanger.Exchange(context.Background(), good); token != "" || err != ErrExchange {
		t.Fatal("provider accepted mismatched PKCE verifier")
	}
	if count, valid := f.provider.observed(); count != 1 || valid {
		t.Fatal("local provider did not reject PKCE mismatch")
	}
}
