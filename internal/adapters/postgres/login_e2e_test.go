package postgres

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5/pgxpool"
	"switchyard/internal/auth/exchange"
	"switchyard/internal/auth/login"
	"switchyard/internal/auth/oidc"
)

const e2eIssuer = "https://issuer.invalid"
const e2eClient = "local-client"
const e2eCode = "local-one-time-code"

type localProvider struct {
	mu                               sync.Mutex
	nonce, challenge, mode, redirect string
	calls                            int
	key, otherKey                    ed25519.PrivateKey
}

func (p *localProvider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	if r.Method != http.MethodPost || r.URL.Path != "/token" || r.ParseForm() != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	wantChallenge := p.challenge
	if p.mode == "wrong-pkce" {
		wantChallenge = "not-the-correct-challenge"
	}
	if r.PostForm.Get("grant_type") != "authorization_code" || r.PostForm.Get("code") != e2eCode || r.PostForm.Get("client_id") != e2eClient || r.PostForm.Get("redirect_uri") != p.redirect || base64.RawURLEncoding.EncodeToString(sum[:]) != wantChallenge {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if p.mode == "provider-error" {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	nonce, audience, key := p.nonce, e2eClient, p.key
	if p.mode == "wrong-nonce" {
		nonce = "wrong-nonce"
	}
	if p.mode == "wrong-audience" {
		audience = "other-client"
	}
	if p.mode == "wrong-signature" {
		key = p.otherKey
	}
	now := time.Now().Unix()
	claims, err := json.Marshal(map[string]any{"iss": e2eIssuer, "sub": "local-user", "aud": audience, "iat": now - 1, "exp": now + 60, "nonce": nonce})
	if err != nil {
		w.WriteHeader(500)
		return
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: key}, nil)
	if err != nil {
		w.WriteHeader(500)
		return
	}
	signed, err := signer.Sign(claims)
	if err != nil {
		w.WriteHeader(500)
		return
	}
	raw, err := signed.CompactSerialize()
	if err != nil {
		w.WriteHeader(500)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"id_token": raw})
}
func (p *localProvider) configure(nonce, challenge, mode string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.nonce, p.challenge, p.mode = nonce, challenge, mode
}
func (p *localProvider) count() int { p.mu.Lock(); defer p.mu.Unlock(); return p.calls }

// This helper is invoked only by TestIsolatedPostgres after the dedicated
// network-none container and private PostgreSQL socket have been checked. It
// uses the public production exchange implementation with a temporary local CA
// and the package-private, production-disabled PostgreSQL test constructor.
func isolatedLoginEndToEnd(t *testing.T, ctx context.Context, store *Store, pool *pgxpool.Pool) {
	t.Helper()
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM switchyard_login.sessions`).Scan(&count); err != nil || count != 0 {
		t.Fatal("isolated session fixture must start empty")
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, _ = pool.Exec(cleanup, `DELETE FROM switchyard_login.transactions`)
		_, _ = pool.Exec(cleanup, `DELETE FROM switchyard_login.sessions`)
	})

	// The process is created solely for this network-none test. Set the trust
	// environment before any TLS root initialization; no real CA is needed.
	caPublic, caPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(101), Subject: pkix.Name{CommonName: "isolated test CA"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, caPublic, caPrivate)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	serverPublic, serverPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{SerialNumber: big.NewInt(102), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, caCert, serverPublic, caPrivate)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	temp := t.TempDir()
	caFile := filepath.Join(temp, "ca.pem")
	if err = os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0600); err != nil {
		t.Fatal(err)
	}
	emptyRoots := filepath.Join(temp, "empty")
	if err = os.Mkdir(emptyRoots, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", caFile)
	t.Setenv("SSL_CERT_DIR", emptyRoots)
	systemRoots, err := x509.SystemCertPool()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = leaf.Verify(x509.VerifyOptions{Roots: systemRoots, DNSName: "127.0.0.1"}); err != nil {
		t.Fatal("isolated CA was not loaded by production TLS verifier")
	}
	// Confirm TLS verification is enabled: this valid leaf does not chain to an
	// empty trust store, and the exchanger itself never receives test transport.
	if _, err = leaf.Verify(x509.VerifyOptions{Roots: x509.NewCertPool(), DNSName: "127.0.0.1"}); err == nil {
		t.Fatal("untrusted certificate accepted")
	}

	pub, signingKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, otherKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := oidc.New(oidc.Config{Issuer: e2eIssuer, ClientID: e2eClient, Algorithms: []string{"EdDSA"}, PublicKeys: [][]byte{pubDER}})
	if err != nil {
		t.Fatal(err)
	}
	provider := &localProvider{key: signingKey, otherKey: otherKey}
	mux := http.NewServeMux()
	mux.Handle("/token", provider)
	var handler *login.Handler
	mux.HandleFunc("/start", func(w http.ResponseWriter, r *http.Request) { handler.Start(w, r) })
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) { handler.Callback(w, r) })
	server := httptest.NewUnstartedServer(mux)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	addr, ok := server.Listener.Addr().(*net.TCPAddr)
	if !ok || addr.IP == nil || !addr.IP.IsLoopback() {
		server.Close()
		t.Fatal("provider listener must be loopback")
	}
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER, caDER}, PrivateKey: serverPrivate, Leaf: leaf}}}
	server.StartTLS()
	t.Cleanup(server.Close)
	redirect := server.URL + "/callback"
	provider.redirect = redirect
	exchanger, err := exchange.New(exchange.Config{TokenEndpoint: server.URL + "/token", ClientID: e2eClient, RedirectURI: redirect, Authentication: exchange.AuthenticationNone})
	if err != nil {
		t.Fatal(err)
	}
	// Exercise the production exchanger against another loopback-only TLS
	// server whose certificate is not issued by our temporary CA.
	var untrustedReached atomic.Bool
	untrusted := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { untrustedReached.Store(true) }))
	untrusted.Config.ErrorLog = log.New(io.Discard, "", 0)
	untrustedAddr, ok := untrusted.Listener.Addr().(*net.TCPAddr)
	if !ok || untrustedAddr.IP == nil || !untrustedAddr.IP.IsLoopback() {
		untrusted.Close()
		t.Fatal("untrusted listener must be loopback")
	}
	untrusted.StartTLS()
	defer untrusted.Close()
	badExchange, err := exchange.New(exchange.Config{TokenEndpoint: untrusted.URL + "/token", ClientID: e2eClient, RedirectURI: redirect, Authentication: exchange.AuthenticationNone})
	if err != nil {
		t.Fatal(err)
	}
	pkceBytes := make([]byte, 32)
	if _, err = rand.Read(pkceBytes); err != nil {
		t.Fatal(err)
	}
	_, err = badExchange.Exchange(ctx, login.ExchangeRequest{TokenEndpoint: untrusted.URL + "/token", ClientID: e2eClient, RedirectURI: redirect, Code: e2eCode, PKCEVerifier: base64.RawURLEncoding.EncodeToString(pkceBytes)})
	if !errors.Is(err, exchange.ErrExchange) || untrustedReached.Load() {
		t.Fatal("exchanger accepted untrusted local TLS")
	}
	handler, err = login.New(login.Config{Issuer: e2eIssuer, ClientID: e2eClient, AuthorizationEndpoint: server.URL + "/authorize", TokenEndpoint: server.URL + "/token", RedirectURI: redirect, SuccessPath: "/done", TransactionTTL: 5 * time.Minute, SessionTTL: time.Hour}, store, exchanger, verifier, store.Sessions())
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	client := &http.Client{Transport: &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}}, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	start := func(mode string) (string, *http.Cookie) {
		t.Helper()
		res, e := client.Get(server.URL + "/start")
		if e != nil {
			t.Fatal("local start unavailable")
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusFound {
			t.Fatalf("unexpected start status %d", res.StatusCode)
		}
		u, e := url.Parse(res.Header.Get("Location"))
		if e != nil {
			t.Fatal("invalid local redirect")
		}
		q := u.Query()
		if q.Get("code_challenge_method") != "S256" || q.Get("nonce") == "" || q.Get("state") == "" {
			t.Fatal("missing login binding")
		}
		var browser *http.Cookie
		for _, c := range res.Cookies() {
			if strings.HasPrefix(c.Name, "__Host-switchyard-login-") {
				browser = c
			}
		}
		if browser == nil || !browser.Secure || !browser.HttpOnly {
			t.Fatal("missing secure binding cookie")
		}
		provider.configure(q.Get("nonce"), q.Get("code_challenge"), mode)
		return q.Get("state"), browser
	}
	callback := func(state string, browser *http.Cookie) (int, []*http.Cookie, string) {
		t.Helper()
		q := url.Values{"state": {state}, "code": {e2eCode}}
		req, e := http.NewRequest("GET", redirect+"?"+q.Encode(), nil)
		if e != nil {
			t.Fatal(e)
		}
		if browser != nil {
			req.AddCookie(browser)
		}
		res, e := client.Do(req)
		if e != nil {
			t.Error("local callback unavailable")
			return 0, nil, ""
		}
		defer res.Body.Close()
		b, e := io.ReadAll(io.LimitReader(res.Body, 4096))
		if e != nil {
			t.Error("local callback response unavailable")
		}
		if strings.Contains(string(b), e2eCode) || strings.Contains(res.Header.Get("Location"), e2eCode) {
			t.Error("callback exposed code")
		}
		return res.StatusCode, res.Cookies(), res.Header.Get("Location")
	}
	state, browser := start("")
	badBrowser := *browser
	random := make([]byte, 32)
	if _, err = rand.Read(random); err != nil {
		t.Fatal(err)
	}
	badBrowser.Value = base64.RawURLEncoding.EncodeToString(random)
	if status, _, _ := callback(state, &badBrowser); status != http.StatusBadRequest || provider.count() != 0 {
		t.Fatal("wrong browser reached exchange")
	}
	const workers = 8
	type response struct {
		status   int
		cookies  []*http.Cookie
		location string
	}
	results := make(chan response, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			status, cookies, location := callback(state, browser)
			results <- response{status, cookies, location}
		}()
	}
	wg.Wait()
	close(results)
	var authenticated *http.Cookie
	success := 0
	for r := range results {
		switch r.status {
		case http.StatusSeeOther:
			success++
			if r.location != "/done" {
				t.Error("unsafe redirect")
			}
			for _, c := range r.cookies {
				if c.Name == "__Host-switchyard-session" {
					authenticated = c
				}
			}
		case http.StatusBadRequest:
		default:
			t.Errorf("unexpected concurrent status %d", r.status)
		}
	}
	if success != 1 || provider.count() != 1 || authenticated == nil {
		t.Fatalf("expected one successful exchange and session; successes=%d calls=%d", success, provider.count())
	}
	digest := login.Digest(sha256.Sum256([]byte(authenticated.Value)))
	saved, err := store.Sessions().Get(ctx, digest)
	if err != nil || saved.Identity != (oidc.Identity{Issuer: e2eIssuer, Subject: "local-user", ClientID: e2eClient}) {
		t.Fatal("issued session not correctly stored")
	}
	// Concurrent reads which linearize before revocation may succeed. Once the
	// revoke has committed, subsequent reads must be inactive.
	reads := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _, e := store.Sessions().Get(ctx, digest); reads <- e }()
	}
	if err = store.Sessions().Revoke(ctx, digest); err != nil {
		t.Fatal("local session revoke failed")
	}
	wg.Wait()
	close(reads)
	for e := range reads {
		if e != nil && !errors.Is(e, ErrSessionInactive) {
			t.Fatal("concurrent session read failed unexpectedly")
		}
	}
	if _, err = store.Sessions().Get(ctx, digest); !errors.Is(err, ErrSessionInactive) {
		t.Fatal("revoked session remained readable")
	}
	if status, _, _ := callback(state, browser); status != http.StatusBadRequest || provider.count() != 1 {
		t.Fatal("replay reached token endpoint")
	}
	var before int
	if err = pool.QueryRow(ctx, `SELECT count(*) FROM switchyard_login.sessions`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		mode   string
		status int
	}{
		{"wrong-pkce", http.StatusServiceUnavailable},
		{"wrong-nonce", http.StatusUnauthorized},
		{"wrong-audience", http.StatusUnauthorized},
		{"wrong-signature", http.StatusUnauthorized},
		{"provider-error", http.StatusServiceUnavailable},
	} {
		state, browser = start(tc.mode)
		beforeCalls := provider.count()
		status, cookies, _ := callback(state, browser)
		if status != tc.status || provider.count() != beforeCalls+1 {
			t.Fatalf("%s produced unexpected result", tc.mode)
		}
		cleared := false
		for _, c := range cookies {
			if c.Name == "__Host-switchyard-session" && c.MaxAge >= 0 {
				t.Fatalf("%s issued a session", tc.mode)
			}
			if c.Name == browser.Name && c.MaxAge < 0 {
				cleared = true
			}
		}
		if !cleared {
			t.Fatalf("%s did not clear consumed binding", tc.mode)
		}
		if status, _, _ = callback(state, browser); status != http.StatusBadRequest {
			t.Fatalf("%s transaction was restored", tc.mode)
		}
	}
	var after int
	if err = pool.QueryRow(ctx, `SELECT count(*) FROM switchyard_login.sessions`).Scan(&after); err != nil || after != before {
		t.Fatal("rejected token created a session")
	}
}
