package oidc

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

func logoutClaims() map[string]any {
	return map[string]any{
		"iss": issuer, "sub": "alice", "sid": "session-1", "aud": clientID,
		"jti": "event-1", "iat": testNow.Unix() - 30, "exp": testNow.Unix() + 60,
		"events": map[string]any{logoutEvent: map[string]any{}},
	}
}

func TestVerifyLogoutValidScopeAndRepeat(t *testing.T) {
	v, key, _ := setup(t)
	for _, tc := range []struct {
		name     string
		edit     func(map[string]any)
		sub, sid string
	}{
		{"both", func(map[string]any) {}, "alice", "session-1"},
		{"subject only", func(c map[string]any) { delete(c, "sid") }, "alice", ""},
		{"session only", func(c map[string]any) { delete(c, "sub") }, "", "session-1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims := logoutClaims()
			tc.edit(claims)
			raw := sign(t, key, jose.EdDSA, claims)
			got, err := v.VerifyLogout(context.Background(), raw)
			if err != nil || got.Issuer != issuer || got.ClientID != clientID || got.Subject != tc.sub || got.SessionID != tc.sid || got.TokenID != "event-1" || !got.IssuedAt.Equal(testNow.Add(-30*time.Second)) || !got.ExpiresAt.Equal(testNow.Add(60*time.Second)) {
				t.Fatalf("valid evidence rejected: %+v, %v", got, err)
			}
			// Replay protection is a consumer/storage responsibility, never a claim
			// made by this pure signature verifier.
			again, err := v.VerifyLogout(context.Background(), raw)
			if err != nil || again != got {
				t.Fatal("unexpected in-memory replay state")
			}
		})
	}
}

func TestVerifyLogoutRS256AndDisallowedAlgorithms(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	c := Config{Issuer: issuer, ClientID: clientID, Algorithms: []string{"RS256"}, PublicKeys: [][]byte{der}}
	v, err := newVerifier(c, func() time.Time { return testNow })
	if err != nil {
		t.Fatal(err)
	}
	got, err := v.VerifyLogout(context.Background(), sign(t, key, jose.RS256, logoutClaims()))
	if err != nil || got.Issuer != issuer || got.ClientID != clientID || got.Subject != "alice" || got.SessionID != "session-1" || got.TokenID != "event-1" {
		t.Fatalf("valid RS256 logout token rejected: %+v, %v", got, err)
	}
	payload, err := json.Marshal(logoutClaims())
	if err != nil {
		t.Fatal(err)
	}
	encoding := base64.RawURLEncoding
	unsigned := encoding.EncodeToString([]byte(`{"alg":"none"}`)) + "." + encoding.EncodeToString(payload) + "."
	cases := map[string]string{
		"PS256": sign(t, key, jose.PS256, logoutClaims()),
		"HS256": sign(t, []byte(strings.Repeat("s", 32)), jose.HS256, logoutClaims()),
		"none":  unsigned,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if got, err := v.VerifyLogout(context.Background(), raw); err != ErrInvalidLogoutToken || got != (LogoutEvidence{}) {
				t.Fatalf("unallowed algorithm accepted: %+v, %v", got, err)
			}
		})
	}
}

func TestVerifyLogoutRejectsInvalidClaims(t *testing.T) {
	v, key, _ := setup(t)
	for _, tc := range []struct {
		name string
		edit func(map[string]any)
	}{
		{"issuer", func(c map[string]any) { c["iss"] = "https://other.test" }},
		{"audience", func(c map[string]any) { c["aud"] = "other" }},
		{"multiple audiences", func(c map[string]any) { c["aud"] = []string{clientID, "other"} }},
		{"azp mismatch", func(c map[string]any) { c["azp"] = "other" }},
		{"nonce", func(c map[string]any) { c["nonce"] = "x" }},
		{"null nonce", func(c map[string]any) { c["nonce"] = nil }},
		{"missing event", func(c map[string]any) { delete(c, "events") }},
		{"null events", func(c map[string]any) { c["events"] = nil }},
		{"null event", func(c map[string]any) { c["events"] = map[string]any{logoutEvent: nil} }},
		{"array event", func(c map[string]any) { c["events"] = map[string]any{logoutEvent: []any{}} }},
		{"case event alias", func(c map[string]any) { c["events"] = map[string]any{strings.ToUpper(logoutEvent): map[string]any{}} }},
		{"missing identity", func(c map[string]any) { delete(c, "sub"); delete(c, "sid") }},
		{"null subject", func(c map[string]any) { c["sub"] = nil }},
		{"empty sid", func(c map[string]any) { c["sid"] = "" }},
		{"invalid subject", func(c map[string]any) { c["sub"] = "用户" }},
		{"oversized sid", func(c map[string]any) { c["sid"] = strings.Repeat("x", 1025) }},
		{"missing jti", func(c map[string]any) { delete(c, "jti") }},
		{"invalid jti", func(c map[string]any) { c["jti"] = " event " }},
		{"missing iat", func(c map[string]any) { delete(c, "iat") }},
		{"future iat", func(c map[string]any) { c["iat"] = testNow.Unix() + 1 }},
		{"too old", func(c map[string]any) { c["iat"] = testNow.Add(-MaxLogoutTokenAge - time.Second).Unix() }},
		{"expired exactly now", func(c map[string]any) { c["exp"] = testNow.Unix() }},
		{"expiration before issue", func(c map[string]any) { c["exp"] = c["iat"] }},
		{"future nbf", func(c map[string]any) { c["nbf"] = testNow.Unix() + 1 }},
		{"claim alias", func(c map[string]any) { c["JTI"] = "event-1" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims := logoutClaims()
			tc.edit(claims)
			raw := sign(t, key, jose.EdDSA, claims)
			got, err := v.VerifyLogout(context.Background(), raw)
			if err != ErrInvalidLogoutToken || got != (LogoutEvidence{}) || strings.Contains(err.Error(), raw) {
				t.Fatalf("invalid token accepted or leaked: %v", err)
			}
		})
	}
	boundary := logoutClaims()
	boundary["iat"] = testNow.Add(-MaxLogoutTokenAge).Unix()
	if _, err := v.VerifyLogout(context.Background(), sign(t, key, jose.EdDSA, boundary)); err != nil {
		t.Fatal("age boundary rejected")
	}
}

func TestVerifyLogoutRejectsSignatureAndAmbiguousEncoding(t *testing.T) {
	v, key, _ := setup(t)
	other, _ := edKey(t)
	base, err := json.Marshal(logoutClaims())
	if err != nil {
		t.Fatal(err)
	}
	duplicates := strings.Replace(string(base), `"jti":"event-1"`, `"jti":"event-1","jti":"event-1"`, 1)
	badUnicode := strings.Replace(string(base), `"sid":"session-1"`, `"sid":"\ud800"`, 1)
	for _, raw := range []string{
		sign(t, other, jose.EdDSA, logoutClaims()),
		signRaw(t, key, jose.EdDSA, []byte(duplicates)),
		signRaw(t, key, jose.EdDSA, []byte(badUnicode)),
		sign(t, key, jose.EdDSA, claims()), // ID token is not a logout token.
		strings.Repeat("a", maxTokenBytes+1),
	} {
		if got, err := v.VerifyLogout(context.Background(), raw); err != ErrInvalidLogoutToken || got != (LogoutEvidence{}) {
			t.Fatal("invalid signature or encoding accepted")
		}
	}
	enc := base64.RawURLEncoding
	for _, header := range []string{
		`{"alg":"EdDSA","Alg":"EdDSA"}`,
		`{"alg":"EdDSA","typ":"at+jwt"}`,
		`{"alg":"EdDSA","jku":"https://other.test"}`,
	} {
		message := enc.EncodeToString([]byte(header)) + "." + enc.EncodeToString(base)
		raw := message + "." + enc.EncodeToString(ed25519.Sign(key, []byte(message)))
		if _, err := v.VerifyLogout(context.Background(), raw); err != ErrInvalidLogoutToken {
			t.Fatal("invalid header accepted")
		}
	}
	for _, typ := range []string{"logout+jwt", "application/logout+jwt"} {
		header, _ := json.Marshal(map[string]string{"alg": "EdDSA", "typ": typ})
		message := enc.EncodeToString(header) + "." + enc.EncodeToString(base)
		raw := message + "." + enc.EncodeToString(ed25519.Sign(key, []byte(message)))
		if _, err := v.VerifyLogout(context.Background(), raw); err != nil {
			t.Fatalf("valid logout type rejected: %v", err)
		}
	}
}

func TestVerifyLogoutCancellationAndNil(t *testing.T) {
	v, key, _ := setup(t)
	raw := sign(t, key, jose.EdDSA, logoutClaims())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got, err := v.VerifyLogout(ctx, raw); !errors.Is(err, context.Canceled) || got != (LogoutEvidence{}) {
		t.Fatal("canceled verification accepted")
	}
	var nilVerifier *Verifier
	if _, err := nilVerifier.VerifyLogout(context.Background(), raw); err != ErrInvalidLogoutToken {
		t.Fatal("nil verifier accepted")
	}
	if _, err := v.VerifyLogout(nil, raw); err != ErrInvalidLogoutToken {
		t.Fatal("nil context accepted")
	}
}

func TestVerifyLogoutRejectsExpiryDuringVerification(t *testing.T) {
	key, der := edKey(t)
	calls := 0
	clock := func() time.Time {
		calls++
		if calls >= 3 {
			return testNow.Add(2 * time.Second)
		}
		return testNow
	}
	v, err := newVerifier(config(der), clock)
	if err != nil {
		t.Fatal(err)
	}
	claims := logoutClaims()
	claims["exp"] = testNow.Add(time.Second).Unix()
	got, err := v.VerifyLogout(context.Background(), sign(t, key, jose.EdDSA, claims))
	if err != ErrInvalidLogoutToken || got != (LogoutEvidence{}) {
		t.Fatal("token expired during verification was accepted")
	}
}
