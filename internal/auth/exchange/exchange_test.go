package exchange

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"switchyard/internal/auth/login"
)

func testConfig(endpoint string, auth Authentication) Config {
	c := Config{TokenEndpoint: endpoint, ClientID: "client: a+&", RedirectURI: "https://example.test/callback", Authentication: auth}
	if auth == AuthenticationClientSecretBasic {
		c.ClientSecret = "secret: +&"
	}
	return c
}
func testRequest(c Config) login.ExchangeRequest {
	return login.ExchangeRequest{TokenEndpoint: c.TokenEndpoint, ClientID: c.ClientID, RedirectURI: c.RedirectURI, Code: "code+secret", PKCEVerifier: strings.Repeat("x", 43)}
}
func testExchanger(t *testing.T, server *httptest.Server, c Config) *Exchanger {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	e, err := newExchanger(c, roots)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.client.CloseIdleConnections() })
	return e
}
func TestExchangeTLSAndAuthentication(t *testing.T) {
	for _, auth := range []Authentication{AuthenticationNone, AuthenticationClientSecretBasic} {
		t.Run(string(auth), func(t *testing.T) {
			type observed struct {
				method, contentType, authorization string
				form                               url.Values
				err                                error
			}
			requests := make(chan observed, 1)
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				err := r.ParseForm()
				select {
				case requests <- observed{r.Method, r.Header.Get("Content-Type"), r.Header.Get("Authorization"), r.PostForm, err}:
				default:
				}
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				fmt.Fprint(w, `{"id_token":"header.payload.signature","access_token":"private","refresh_token":"private","extension":{"value":1}}`)
			}))
			defer s.Close()
			c := testConfig(s.URL+"/token", auth)
			e := testExchanger(t, s, c)
			in := testRequest(c)
			token, err := e.Exchange(context.Background(), in)
			if err != nil || token != "header.payload.signature" {
				t.Fatalf("exchange failed %q %v", token, err)
			}
			var got observed
			select {
			case got = <-requests:
			default:
				t.Fatal("request was not recorded")
			}
			if got.err != nil || got.method != "POST" || got.contentType != "application/x-www-form-urlencoded" {
				t.Fatalf("bad request: %+v", got)
			}
			expected := url.Values{"grant_type": {"authorization_code"}, "code": {in.Code}, "code_verifier": {in.PKCEVerifier}, "redirect_uri": {c.RedirectURI}}
			expectedAuth := ""
			if auth == AuthenticationNone {
				expected.Set("client_id", c.ClientID)
			} else {
				expectedAuth = "Basic " + base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(c.ClientID)+":"+url.QueryEscape(c.ClientSecret)))
			}
			if !reflect.DeepEqual(got.form, expected) || got.authorization != expectedAuth {
				t.Fatal("incorrect auth or form")
			}
		})
	}
}
func TestExchangeRejectsBadResponses(t *testing.T) {
	cases := []struct {
		name, body, contentType, encoding string
		status                            int
	}{
		{"duplicate", `{"id_token":"a","id_token":"b"}`, "application/json", "", 200},
		{"escaped duplicate", `{"id_token":"a","id_\u0074oken":"b"}`, "application/json", "", 200},
		{"case alias", `{"id_token":"a","ID_TOKEN":"b"}`, "application/json", "", 200},
		{"other field case alias", `{"id_token":"a","ACCESS_TOKEN":"b"}`, "application/json", "", 200},
		{"nested duplicate", `{"id_token":"a","other":{"x":1,"x":2}}`, "application/json", "", 200},
		{"invalid unicode", `{"id_token":"a","other":"\ud800"}`, "application/json", "", 200},
		{"invalid utf8", "{\"id_token\":\"a\",\"x\":\"\xff\"}", "application/json", "", 200},
		{"null", `{"id_token":null}`, "application/json", "", 200},
		{"no token", `{"access_token":"secret"}`, "application/json", "", 200},
		{"bad token", `{"id_token":"a b"}`, "application/json", "", 200},
		{"array", `[]`, "application/json", "", 200},
		{"trailing", `{"id_token":"a"} {}`, "application/json", "", 200},
		{"oversize", `{"id_token":"` + strings.Repeat("x", maxTokenBytes+1) + `"}`, "application/json", "", 200},
		{"body limit", strings.Repeat("x", maxResponseBytes+1), "application/json", "", 200},
		{"wrong type", `{"id_token":"a"}`, "text/plain", "", 200},
		{"encoding", `{"id_token":"a"}`, "application/json", "gzip", 200},
		{"error response", `{"error_description":"super-secret"}`, "application/json", "", 400},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			var calls atomic.Int32
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.Header().Set("Content-Type", tt.contentType)
				if tt.encoding != "" {
					w.Header().Set("Content-Encoding", tt.encoding)
				}
				w.WriteHeader(tt.status)
				fmt.Fprint(w, tt.body)
			}))
			defer s.Close()
			c := testConfig(s.URL, AuthenticationNone)
			e := testExchanger(t, s, c)
			token, err := e.Exchange(context.Background(), testRequest(c))
			if token != "" || err != ErrExchange || calls.Load() != 1 {
				t.Fatalf("unexpected result %q %v %d", token, err, calls.Load())
			}
		})
	}
}

func TestExchangeBoundsHeadersAndWaits(t *testing.T) {
	t.Run("headers", func(t *testing.T) {
		s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Large", strings.Repeat("x", maxHeaderBytes+1024))
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"id_token":"ok"}`)
		}))
		defer s.Close()
		c := testConfig(s.URL, AuthenticationNone)
		e := testExchanger(t, s, c)
		if token, err := e.Exchange(context.Background(), testRequest(c)); token != "" || err != ErrExchange {
			t.Fatal("oversized response headers accepted")
		}
	})
	t.Run("in-flight cancellation", func(t *testing.T) {
		started := make(chan struct{}, 1)
		release := make(chan struct{})
		s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case started <- struct{}{}:
			default:
			}
			<-release
		}))
		defer s.Close()
		defer close(release)
		c := testConfig(s.URL, AuthenticationNone)
		e := testExchanger(t, s, c)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() { _, err := e.Exchange(ctx, testRequest(c)); done <- err }()
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("server did not receive request within deadline")
		}
		cancel()
		select {
		case err := <-done:
			if err != ErrExchange {
				t.Fatal("cancellation did not fail closed")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("canceled request did not finish within deadline")
		}
	})
}
func TestExchangeEndpointConfigurationAndTLS(t *testing.T) {
	var hits atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"id_token":"ok"}`)
	}))
	defer s.Close()
	c := testConfig(s.URL, AuthenticationNone)
	e, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	defer e.client.CloseIdleConnections()
	if _, err = e.Exchange(context.Background(), testRequest(c)); err != ErrExchange || hits.Load() != 0 {
		t.Fatal("untrusted certificate accepted")
	}
	e = testExchanger(t, s, c)
	request := testRequest(c)
	request.TokenEndpoint = s.URL + "/other"
	if _, err = e.Exchange(context.Background(), request); err != ErrExchange || hits.Load() != 0 {
		t.Fatal("endpoint mismatch sent request")
	}
	for _, mutate := range []func(*Config){func(c *Config) { c.TokenEndpoint = "http://example.test" }, func(c *Config) { c.TokenEndpoint = "https://user:pass@example.test" }, func(c *Config) { c.TokenEndpoint = "https://example.test/?query=1" }, func(c *Config) { c.RedirectURI = "https://example.test/" }, func(c *Config) { c.Authentication = "unknown" }, func(c *Config) { c.ClientSecret = "unexpected" }} {
		bad := c
		mutate(&bad)
		if _, err = New(bad); err != ErrConfiguration {
			t.Fatal("accepted bad configuration")
		}
	}
}
func TestExchangeNeverFollowsRedirectOrRetries(t *testing.T) {
	var destinationHits, sourceHits atomic.Int32
	dest := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { destinationHits.Add(1) }))
	defer dest.Close()
	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sourceHits.Add(1)
		http.Redirect(w, r, dest.URL, http.StatusTemporaryRedirect)
	}))
	defer source.Close()
	c := testConfig(source.URL, AuthenticationClientSecretBasic)
	e := testExchanger(t, source, c)
	if _, err := e.Exchange(context.Background(), testRequest(c)); err != ErrExchange || sourceHits.Load() != 1 || destinationHits.Load() != 0 {
		t.Fatalf("redirect followed or retried")
	}
}
func TestExchangeCancellationAndConcurrentUse(t *testing.T) {
	var count atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"id_token":"ok"}`)
	}))
	defer s.Close()
	c := testConfig(s.URL, AuthenticationNone)
	e := testExchanger(t, s, c)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := e.Exchange(ctx, testRequest(c)); err != ErrExchange || count.Load() != 0 {
		t.Fatal("canceled call sent request")
	}
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second*3)
			defer cancel()
			token, err := e.Exchange(ctx, testRequest(c))
			if err != nil || token != "ok" {
				t.Errorf("concurrent exchange: %v", err)
			}
		}()
	}
	wg.Wait()
}
