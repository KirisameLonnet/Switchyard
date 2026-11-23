package oidc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

func jwkMap(t *testing.T, key any, kid, use, alg string) map[string]any {
	t.Helper()
	b, err := json.Marshal(jose.JSONWebKey{Key: key, KeyID: kid, Use: use, Algorithm: alg})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func jwksBytes(t *testing.T, keys ...map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{"keys": keys})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func jwksConfig() Config {
	return Config{Issuer: issuer, ClientID: clientID, Algorithms: []string{"RS256"}}
}

func liveClaims() map[string]any {
	c := claims()
	now := time.Now().Unix()
	c["iat"] = now - 5
	c["exp"] = now + 60
	return c
}

func TestJWKSImportRotationAndCertificate(t *testing.T) {
	a, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	b, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1)}, &x509.Certificate{SerialNumber: big.NewInt(1)}, &a.PublicKey, a)
	if err != nil {
		t.Fatal(err)
	}
	ka := jwkMap(t, &a.PublicKey, "key-a", "sig", "RS256")
	ka["x5c"] = []string{base64.StdEncoding.EncodeToString(cert)}
	kb := jwkMap(t, &b.PublicKey, "key-b", "sig", "RS256")
	enc := jwkMap(t, &b.PublicKey, "encryption", "enc", "RSA-OAEP")
	enc["key_ops"] = []string{"encrypt"}
	snapshot := jwksBytes(t, ka, kb, enc)
	v, err := NewFromJWKS(jwksConfig(), snapshot)
	if err != nil {
		t.Fatal(err)
	}
	for i := range snapshot {
		snapshot[i] = 0
	}
	for _, key := range []*rsa.PrivateKey{a, b} {
		if _, err := v.Verify(context.Background(), sign(t, key, jose.RS256, liveClaims()), nonce); err != nil {
			t.Fatalf("trusted key failed: %v", err)
		}
	}
	after, err := NewFromJWKS(jwksConfig(), jwksBytes(t, kb))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := after.Verify(context.Background(), sign(t, a, jose.RS256, liveClaims()), nonce); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("removed key accepted: %v", err)
	}
	if _, err := after.Verify(context.Background(), sign(t, b, jose.RS256, liveClaims()), nonce); err != nil {
		t.Fatalf("replacement key failed: %v", err)
	}
	badCert := jwkMap(t, &b.PublicKey, "b", "sig", "RS256")
	badCert["x5c"] = ka["x5c"]
	if _, err := NewFromJWKS(jwksConfig(), jwksBytes(t, badCert)); err == nil {
		t.Fatal("mismatched x5c accepted")
	}
}

func TestJWKSRejectInvalidSnapshots(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	good := func() map[string]any { return jwkMap(t, &key.PublicKey, "a", "sig", "RS256") }
	mutated := func(field string, value any) []byte {
		m := good()
		m[field] = value
		return jwksBytes(t, m)
	}
	cases := map[string][]byte{
		"empty":                   nil,
		"empty keys":              []byte(`{"keys":[]}`),
		"duplicate JSON":          []byte(`{"keys":[],"keys":[]}`),
		"case alias":              mutated("KID", "a"),
		"duplicate kid":           jwksBytes(t, good(), good()),
		"private RSA":             jwksBytes(t, jwkMap(t, key, "a", "sig", "RS256")),
		"symmetric":               []byte(`{"keys":[{"kid":"a","kty":"oct","k":"AQID","use":"enc"}]}`),
		"weak RSA":                jwksBytes(t, jwkMap(t, &weak.PublicKey, "a", "sig", "RS256")),
		"wrong algorithm":         mutated("alg", "EdDSA"),
		"wrong use":               mutated("use", "unknown"),
		"control in kid":          mutated("kid", "a\x00b"),
		"inconsistent operations": mutated("key_ops", []string{"sign", "verify"}),
		"empty operations":        mutated("key_ops", []string{}),
		"certificate url":         mutated("x5u", "https://invalid.example/cert"),
		"bad certificate":         mutated("x5c", []string{"not-base64"}),
		"oversized":               []byte(strings.Repeat(" ", maxJWKSBytes+1)),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := NewFromJWKS(jwksConfig(), raw); err == nil {
				t.Fatal("invalid snapshot accepted")
			}
		})
	}
	if _, err := NewFromJWKS(Config{Issuer: issuer, ClientID: clientID, Algorithms: []string{"RS256", "EdDSA"}}, mutated("alg", "EdDSA")); err == nil {
		t.Fatal("key type and allowed algorithm mismatch accepted")
	}
	unspecified := good()
	delete(unspecified, "use")
	enc := jwkMap(t, &key.PublicKey, "enc", "enc", "RSA-OAEP")
	if _, err := NewFromJWKS(jwksConfig(), jwksBytes(t, unspecified, enc)); err == nil {
		t.Fatal("ambiguous use in mixed key set accepted")
	}
	tooMany := make([]map[string]any, maxJWKSKeys+1)
	for i := range tooMany {
		tooMany[i] = good()
	}
	if _, err := NewFromJWKS(jwksConfig(), jwksBytes(t, tooMany...)); err == nil {
		t.Fatal("too many keys accepted")
	}
	config := jwksConfig()
	config.PublicKeys = [][]byte{{1}}
	if _, err := NewFromJWKS(config, jwksBytes(t, good())); err == nil {
		t.Fatal("mixed provisioned key sources accepted")
	}
}

func TestJWKSEd25519AndClaims(t *testing.T) {
	key, der := edKey(t)
	publicKey, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		t.Fatal(err)
	}
	config := Config{Issuer: issuer, ClientID: clientID, Algorithms: []string{"EdDSA"}}
	v, err := NewFromJWKS(config, jwksBytes(t, jwkMap(t, publicKey, "ed", "sig", "EdDSA")))
	if err != nil {
		t.Fatal(err)
	}
	token := sign(t, key, jose.EdDSA, liveClaims())
	if _, err := v.Verify(context.Background(), token, nonce); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(context.Background(), token, "wrong"); !errors.Is(err, ErrInvalidToken) {
		t.Fatal("nonce mismatch accepted")
	}
}
