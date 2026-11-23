package oryauth

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"switchyard/internal/service/inventory"
)

func TestDistinctTraitNamesRemainValid(t *testing.T) {
	body := strings.Replace(responseJSON(), `"traits":{}`, `"traits":{"City":"A","city":"B"}`, 1)
	f := startOry(t, 200, body)
	got := callAuth(t, testAuthenticator(t, f, true), []string{cookieName + "=" + cookieValue}, nil)
	if got.err != nil || got.p.ID != principal("local-installation-id", identityID) {
		t.Fatalf("case-distinct traits rejected: %v", got.err)
	}
}

func TestSecurityAliasesAndExactDuplicatesRemainInvalid(t *testing.T) {
	base := responseJSON()
	for _, tc := range []struct{ name, body string }{
		{"duplicate trait", strings.Replace(base, `"traits":{}`, `"traits":{"city":"A","city":"B"}`, 1)},
		{"escaped duplicate trait", strings.Replace(base, `"traits":{}`, `"traits":{"city":"A","c\u0069ty":"B"}`, 1)},
		{"root security alias", strings.Replace(base, `"active":true`, `"active":true,"ACTIVE":false`, 1)},
		{"identity security alias", strings.Replace(base, `"state":"active"`, `"state":"active","STATE":"inactive"`, 1)},
		{"unicode security alias", strings.Replace(base, `"state":"active"`, `"state":"active","ſtate":"inactive"`, 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := startOry(t, 200, tc.body)
			got := callAuth(t, testAuthenticator(t, f, true), []string{cookieName + "=" + cookieValue}, nil)
			if got.err != ErrUnavailable || got.p != (inventory.Principal{}) {
				t.Fatalf("ambiguous response accepted: %v", got.err)
			}
		})
	}
}

type fakeRoundTrip func(*http.Request) (*http.Response, error)

func (f fakeRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type countingBody struct {
	reader *strings.Reader
	read   int
	closed bool
}

func (b *countingBody) Read(p []byte) (int, error) {
	n, err := b.reader.Read(p)
	b.read += n
	return n, err
}
func (b *countingBody) Close() error { b.closed = true; return nil }

func TestTransportBoundsValidJSONBeforeSDK(t *testing.T) {
	base := strings.TrimSuffix(responseJSON(), "}") + `,"padding":"`
	suffix := `"}`
	for _, tc := range []struct {
		name     string
		size     int
		accepted bool
	}{
		{"exactly limit", maxResponseBytes, true},
		{"one byte over limit", maxResponseBytes + 1, false},
		{"much larger", maxResponseBytes * 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := base + strings.Repeat("x", tc.size-len(base)-len(suffix)) + suffix
			body := &countingBody{reader: strings.NewReader(payload)}
			transport := &boundedTransport{
				expectedHost: "127.0.0.1:9999",
				base: fakeRoundTrip(func(*http.Request) (*http.Response, error) {
					return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: body}, nil
				}),
			}
			req := httptest.NewRequest(http.MethodGet, "https://127.0.0.1:9999/sessions/whoami", nil)
			req.Header.Set("Cookie", cookieName+"="+cookieValue)
			response, err := transport.RoundTrip(req)
			if tc.accepted {
				if err != nil || response == nil {
					t.Fatalf("bounded valid response rejected: %v", err)
				}
				_ = response.Body.Close()
			} else if err != ErrUnavailable || response != nil {
				t.Fatalf("oversized valid response accepted: %v", err)
			}
			if !body.closed || body.read > maxResponseBytes+1 {
				t.Fatalf("transport exceeded read budget or leaked body: read=%d closed=%v", body.read, body.closed)
			}
		})
	}
}

func TestOversizedResponseOverTLSFailsClosed(t *testing.T) {
	f := startOry(t, 200, strings.Repeat("x", maxResponseBytes+1))
	got := callAuth(t, testAuthenticator(t, f, true), []string{cookieName + "=" + cookieValue}, nil)
	if got.err == nil || got.p != (inventory.Principal{}) {
		t.Fatal("oversized TLS response authenticated")
	}
}
