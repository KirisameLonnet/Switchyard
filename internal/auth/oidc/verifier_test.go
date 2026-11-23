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

var testNow = time.Unix(1800000000, 0)

const issuer = "https://id.example.test"
const clientID = "switchyard-login"
const nonce = "server-bound-random-nonce"

func edKey(t *testing.T) (ed25519.PrivateKey, []byte) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return priv, der
}
func config(der []byte) Config {
	return Config{Issuer: issuer, ClientID: clientID, Algorithms: []string{"EdDSA"}, PublicKeys: [][]byte{der}}
}
func claims() map[string]any {
	return map[string]any{"iss": issuer, "sub": "alice", "aud": clientID, "iat": testNow.Unix() - 60, "exp": testNow.Unix() + 60, "nonce": nonce}
}
func signRaw(t *testing.T, key any, alg jose.SignatureAlgorithm, payload []byte) string {
	t.Helper()
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, nil)
	if err != nil {
		t.Fatal(err)
	}
	object, err := s.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := object.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func sign(t *testing.T, key any, alg jose.SignatureAlgorithm, c map[string]any) string {
	t.Helper()
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return signRaw(t, key, alg, b)
}
func setup(t *testing.T) (*Verifier, ed25519.PrivateKey, []byte) {
	t.Helper()
	priv, der := edKey(t)
	v, err := newVerifier(config(der), func() time.Time { return testNow })
	if err != nil {
		t.Fatal(err)
	}
	return v, priv, der
}

func TestVerify(t *testing.T) {
	v, key, _ := setup(t)
	good := sign(t, key, jose.EdDSA, claims())
	id, err := v.Verify(context.Background(), good, nonce)
	if err != nil || id != (Identity{Issuer: issuer, Subject: "alice", ClientID: clientID}) {
		t.Fatalf("valid identity: %+v, %v", id, err)
	}
	cases := []struct {
		name          string
		mutate        func(map[string]any)
		expectedNonce string
	}{
		{"wrong issuer", func(c map[string]any) { c["iss"] = "https://other.example.test" }, nonce},
		{"wrong audience", func(c map[string]any) { c["aud"] = "other" }, nonce},
		{"multiple audiences", func(c map[string]any) { c["aud"] = []string{clientID, "other"}; c["azp"] = clientID }, nonce},
		{"wrong azp", func(c map[string]any) { c["azp"] = "other" }, nonce},
		{"expired", func(c map[string]any) { c["exp"] = testNow.Unix() }, nonce},
		{"future issued", func(c map[string]any) { c["iat"] = testNow.Unix() + 1 }, nonce},
		{"missing issued", func(c map[string]any) { delete(c, "iat") }, nonce},
		{"missing expiry", func(c map[string]any) { delete(c, "exp") }, nonce},
		{"null expiry", func(c map[string]any) { c["exp"] = nil }, nonce},
		{"future nbf", func(c map[string]any) { c["nbf"] = testNow.Unix() + 1 }, nonce},
		{"missing subject", func(c map[string]any) { delete(c, "sub") }, nonce},
		{"empty subject", func(c map[string]any) { c["sub"] = " " }, nonce},
		{"missing nonce", func(c map[string]any) { delete(c, "nonce") }, nonce},
		{"nonce mismatch", func(c map[string]any) {}, "different-session"},
		{"missing expected nonce", func(c map[string]any) {}, ""},
		{"alias claim", func(c map[string]any) { c["ISS"] = issuer }, nonce},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := claims()
			tc.mutate(c)
			raw := sign(t, key, jose.EdDSA, c)
			id, err := v.Verify(context.Background(), raw, tc.expectedNonce)
			if !errors.Is(err, ErrInvalidToken) || id != (Identity{}) {
				t.Fatalf("expected invalid; id=%+v err=%v", id, err)
			}
			if strings.Contains(err.Error(), raw) {
				t.Fatal("token leaked into error")
			}
		})
	}
	// A matching nonce is not one-time storage: the caller must atomically
	// consume the bound login transaction before reaching this verifier again.
	if _, err = v.Verify(context.Background(), good, nonce); err != nil {
		t.Fatalf("repeat documents caller responsibility: %v", err)
	}
}

func TestKeysAlgorithmsAndRotation(t *testing.T) {
	v, key, der := setup(t)
	other, otherDER := edKey(t)
	if _, err := v.Verify(context.Background(), sign(t, other, jose.EdDSA, claims()), nonce); !errors.Is(err, ErrInvalidToken) {
		t.Fatal("untrusted signing key accepted")
	}
	rotated := config(otherDER)
	rotated.PublicKeys = append(rotated.PublicKeys, der)
	both, err := newVerifier(rotated, func() time.Time { return testNow })
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []ed25519.PrivateKey{key, other} {
		if _, err := both.Verify(context.Background(), sign(t, k, jose.EdDSA, claims()), nonce); err != nil {
			t.Fatal(err)
		}
	}
	rotated.PublicKeys = rotated.PublicKeys[:1]
	after, err := newVerifier(rotated, func() time.Time { return testNow })
	if err != nil {
		t.Fatal(err)
	}
	if _, err = after.Verify(context.Background(), sign(t, key, jose.EdDSA, claims()), nonce); !errors.Is(err, ErrInvalidToken) {
		t.Fatal("removed key accepted")
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaDER, err := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	rsaConfig := config(rsaDER)
	rsaConfig.Algorithms = []string{"RS256"}
	rv, err := newVerifier(rsaConfig, func() time.Time { return testNow })
	if err != nil {
		t.Fatal(err)
	}
	if _, err = rv.Verify(context.Background(), sign(t, rsaKey, jose.RS256, claims()), nonce); err != nil {
		t.Fatal(err)
	}
	if _, err = rv.Verify(context.Background(), sign(t, rsaKey, jose.PS256, claims()), nonce); !errors.Is(err, ErrInvalidToken) {
		t.Fatal("wrong algorithm accepted")
	}
	// Configuration is copied: changing original DER and slices cannot change trust.
	for i := range der {
		der[i] = 0
	}
	rotated.Algorithms[0] = "none"
	if _, err = v.Verify(context.Background(), sign(t, key, jose.EdDSA, claims()), nonce); err != nil {
		t.Fatal("verifier aliases caller configuration")
	}
}

func TestInvalidConfiguration(t *testing.T) {
	_, der := edKey(t)
	cases := []struct {
		name string
		edit func(*Config)
	}{
		{"empty issuer", func(c *Config) { c.Issuer = "" }}, {"http issuer", func(c *Config) { c.Issuer = "http://issuer.test" }},
		{"empty client", func(c *Config) { c.ClientID = "" }}, {"no keys", func(c *Config) { c.PublicKeys = nil }},
		{"bad key", func(c *Config) { c.PublicKeys = [][]byte{{1}} }}, {"no algorithms", func(c *Config) { c.Algorithms = nil }},
		{"symmetric", func(c *Config) { c.Algorithms = []string{"HS256"} }}, {"none", func(c *Config) { c.Algorithms = []string{"none"} }},
		{"mismatched key", func(c *Config) { c.Algorithms = []string{"RS256"} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := config(der)
			tc.edit(&c)
			if _, err := New(c); err == nil {
				t.Fatal("accepted invalid config")
			}
		})
	}
}

func TestMalformedAndCancellation(t *testing.T) {
	v, key, _ := setup(t)
	for _, raw := range []string{"", "x.y.z", strings.Repeat("a", maxTokenBytes+1), signRaw(t, key, jose.EdDSA, []byte(`{"iss":"https://id.example.test","iss":"https://id.example.test"}`)), signRaw(t, key, jose.EdDSA, []byte(`{"nested":{"a":1,"a":2}}`))} {
		if _, err := v.Verify(context.Background(), raw, nonce); !errors.Is(err, ErrInvalidToken) {
			t.Fatal("malformed token accepted")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := v.Verify(ctx, sign(t, key, jose.EdDSA, claims()), nonce); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation ignored")
	}
	var nilVerifier *Verifier
	if _, err := nilVerifier.Verify(context.Background(), "x", nonce); !errors.Is(err, ErrInvalidToken) {
		t.Fatal("nil verifier accepted")
	}
}

func TestRejectConflictingHeadersAndAccessTokenType(t *testing.T) {
	v, key, _ := setup(t)
	payload, err := json.Marshal(claims())
	if err != nil {
		t.Fatal(err)
	}
	for _, header := range []string{
		`{"alg":"EdDSA","alg":"EdDSA"}`,
		`{"alg":"EdDSA","Alg":"EdDSA"}`,
		`{"alg":"EdDSA","typ":"at+jwt"}`,
		`{"alg":"EdDSA","jku":"https://id.example.test/keys"}`,
	} {
		enc := base64.RawURLEncoding
		message := enc.EncodeToString([]byte(header)) + "." + enc.EncodeToString(payload)
		raw := message + "." + enc.EncodeToString(ed25519.Sign(key, []byte(message)))
		if _, err := v.Verify(context.Background(), raw, nonce); !errors.Is(err, ErrInvalidToken) {
			t.Fatal("ambiguous or access-token header accepted")
		}
	}
}

func TestUnicodeDecodingDoesNotChangeSignedNonce(t *testing.T) {
	v, key, _ := setup(t)
	base, err := json.Marshal(claims())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, encoded, expected string
		valid                   bool
	}{
		{"unpaired high", `"\ud800"`, "\ufffd", false},
		{"unpaired low", `"\udc00"`, "\ufffd", false},
		{"invalid UTF-8", "\"\xff\"", "\ufffd", false},
		{"valid surrogate pair", `"\ud83d\ude00"`, "😀", true},
		{"escaped backslash", `"\\ud800"`, `\ud800`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := strings.Replace(string(base), `"`+nonce+`"`, tc.encoded, 1)
			raw := signRaw(t, key, jose.EdDSA, []byte(payload))
			_, err := v.Verify(context.Background(), raw, tc.expected)
			if tc.valid && err != nil {
				t.Fatal("valid Unicode rejected")
			}
			if !tc.valid && !errors.Is(err, ErrInvalidToken) {
				t.Fatal("malformed Unicode accepted")
			}
		})
	}
	enc := base64.RawURLEncoding
	for _, header := range [][]byte{[]byte("{\"alg\":\"EdDSA\",\"x\":\"\xff\"}"), []byte(`{"alg":"EdDSA","x":"\ud800"}`)} {
		message := enc.EncodeToString(header) + "." + enc.EncodeToString(base)
		raw := message + "." + enc.EncodeToString(ed25519.Sign(key, []byte(message)))
		if _, err := v.Verify(context.Background(), raw, nonce); !errors.Is(err, ErrInvalidToken) {
			t.Fatal("malformed header Unicode accepted")
		}
	}
}
