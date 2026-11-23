package browserwrite

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

type nilHandler struct{}

func (*nilHandler) ServeHTTP(http.ResponseWriter, *http.Request) { panic("nil handler") }

func TestRestrictedConfiguration(t *testing.T) {
	h := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	for _, origin := range []string{
		"https://localhost", "https://127.0.0.1:3000", "https://[::1]:3000", "https://app.example.test", "https://example.xn--p1ai",
	} {
		if _, err := NewRestricted(origin, h); err != nil {
			t.Fatalf("valid origin rejected %q: %v", origin, err)
		}
	}
	for _, origin := range []string{
		"", "http://localhost", "https://", "https://user@localhost", "https://localhost/", "https://localhost?x=1",
		"https://localhost#f", "https://localhost:", "https://localhost:0", "https://localhost:443", "https://localhost:0443", "https://localhost:65536", "https://[::1]:443",
		"https://LOCALHOST", "https://.localhost", "https://localhost.", "https://-bad.test", "https://bad_.test",
		"https://127.1", "https://0177.0.0.1", "https://0x7f.0.0.1", "https://example.123", "https://example.0x123", "https://example.1a",
		"https://[::ffff:127.0.0.1]", "https://[fe80::1%25eth0]", "https://example.com\r\nX: y", strings.Repeat("a", 513),
	} {
		if _, err := NewRestricted(origin, h); err == nil {
			t.Fatalf("invalid origin accepted %q", origin)
		}
	}
	var typedNil *nilHandler
	for _, next := range []http.Handler{nil, typedNil, http.HandlerFunc(nil)} {
		if _, err := NewRestricted("https://localhost", next); err == nil {
			t.Fatal("nil handler accepted")
		}
	}
}

func TestRestrictedRealTLS(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewUnstartedServer(nil)
	origin := "https://" + server.Listener.Addr().String()
	guard, err := NewRestricted(origin, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	if err != nil {
		t.Fatal(err)
	}
	server.Config.Handler = guard
	server.StartTLS()
	defer server.Close()

	type testCase struct {
		name, method, host string
		origins, sites     []string
		forwarded          bool
		want               int
	}
	cases := []testCase{
		{name: "same origin", origins: []string{origin}, sites: []string{"same-origin"}, want: http.StatusNoContent},
		{name: "no cookie bypass", origins: nil, sites: []string{"same-origin"}, want: http.StatusForbidden},
		{name: "missing fetch metadata", origins: []string{origin}, want: http.StatusForbidden},
		{name: "both missing", want: http.StatusForbidden},
		{name: "other origin", origins: []string{"https://attacker.invalid"}, sites: []string{"cross-site"}, want: http.StatusForbidden},
		{name: "cross site even with matching origin", origins: []string{origin}, sites: []string{"cross-site"}, want: http.StatusForbidden},
		{name: "same site is not same origin", origins: []string{origin}, sites: []string{"same-site"}, want: http.StatusForbidden},
		{name: "none is not same origin", origins: []string{origin}, sites: []string{"none"}, want: http.StatusForbidden},
		{name: "scheme downgrade", origins: []string{strings.Replace(origin, "https://", "http://", 1)}, sites: []string{"same-origin"}, want: http.StatusForbidden},
		{name: "null origin", origins: []string{"null"}, sites: []string{"same-origin"}, want: http.StatusForbidden},
		{name: "duplicated origins", origins: []string{origin, origin}, sites: []string{"same-origin"}, want: http.StatusForbidden},
		{name: "combined origins", origins: []string{origin + ", " + origin}, sites: []string{"same-origin"}, want: http.StatusForbidden},
		{name: "duplicated fetch metadata", origins: []string{origin}, sites: []string{"same-origin", "same-origin"}, want: http.StatusForbidden},
		{name: "host mismatch with spoofed forwarding", host: "attacker.invalid", origins: []string{origin}, sites: []string{"same-origin"}, forwarded: true, want: http.StatusForbidden},
		{name: "origin mismatch with spoofed forwarding", origins: []string{"https://attacker.invalid"}, sites: []string{"same-origin"}, forwarded: true, want: http.StatusForbidden},
		{name: "safe method cannot pass", method: http.MethodGet, origins: []string{origin}, sites: []string{"same-origin"}, want: http.StatusForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			method := tc.method
			if method == "" {
				method = http.MethodPost
			}
			req, err := http.NewRequest(method, server.URL+"/v1/intent:submit", strings.NewReader("{}"))
			if err != nil {
				t.Fatal(err)
			}
			for _, value := range tc.origins {
				req.Header.Add("Origin", value)
			}
			for _, value := range tc.sites {
				req.Header.Add("Sec-Fetch-Site", value)
			}
			if tc.host != "" {
				req.Host = tc.host
			}
			if tc.forwarded {
				req.Header.Set("X-Forwarded-Host", server.Listener.Addr().String())
				req.Header.Set("X-Forwarded-Proto", "https")
				req.Header.Set("Forwarded", "proto=https;host="+server.Listener.Addr().String())
			}
			before := calls.Load()
			response, err := server.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, response.Body)
			_ = response.Body.Close()
			if response.StatusCode != tc.want {
				t.Fatalf("status = %d, want %d", response.StatusCode, tc.want)
			}
			wantCalls := before
			if tc.want == http.StatusNoContent {
				wantCalls++
			}
			if calls.Load() != wantCalls {
				t.Fatal("incorrect downstream call count")
			}
		})
	}

	// Sending a claimed HTTPS origin to the same handler over plaintext is denied.
	plain := httptest.NewServer(guard)
	defer plain.Close()
	req, err := http.NewRequest(http.MethodPost, plain.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = server.Listener.Addr().String()
	req.Header.Set("Origin", origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("X-Forwarded-Proto", "https")
	before := calls.Load()
	response, err := plain.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusForbidden || calls.Load() != before {
		t.Fatal("plaintext request reached downstream")
	}
}
