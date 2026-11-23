// Package oidc verifies ID tokens received during an OIDC authorization-code
// login callback. It is not an API access-token validator, a browser session,
// an authorization decision, or a complete login flow.
package oidc

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	core "github.com/coreos/go-oidc/v3/oidc"
)

const maxTokenBytes = 64 << 10
const maxKeys = 16

var ErrInvalidToken = errors.New("invalid ID token")

// Config pins a trusted issuer, its client ID, signature algorithms and keys.
// PublicKeys are trusted PKIX SubjectPublicKeyInfo DER values, provisioned out
// of band. There is no discovery, JWKS fetch, network access or automatic key
// rotation. Replace the verifier with a newly provisioned one when rotating;
// retaining old keys allows their tokens until they expire. This initial
// implementation accepts only RS256 (RSA >= 2048 bits) and EdDSA (Ed25519).
type Config struct {
	Issuer     string
	ClientID   string
	Algorithms []string
	PublicKeys [][]byte
}

// Identity uses separate fields so issuer and subject cannot be ambiguously
// concatenated. ClientID is the single audience validated from the ID token.
// These fields represent an OIDC end-user identity, not authorization.
type Identity struct{ Issuer, Subject, ClientID string }

type Verifier struct {
	verifier         *core.IDTokenVerifier
	issuer, clientID string
	now              func() time.Time
}

func New(c Config) (*Verifier, error) { return newVerifier(c, time.Now) }

// Binding returns this verifier's immutable, trusted issuer and client ID.
func (v *Verifier) Binding() (issuer, clientID string) {
	if v == nil {
		return "", ""
	}
	return v.issuer, v.clientID
}

func newVerifier(c Config, now func() time.Time) (*Verifier, error) {
	u, err := url.Parse(c.Issuer)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.TrimSpace(c.Issuer) != c.Issuer || strings.TrimSpace(c.ClientID) != c.ClientID || c.ClientID == "" || len(c.ClientID) > 1024 || now == nil {
		return nil, errors.New("invalid OIDC configuration")
	}
	if len(c.Algorithms) == 0 || len(c.Algorithms) > 2 || len(c.PublicKeys) == 0 || len(c.PublicKeys) > maxKeys {
		return nil, errors.New("invalid OIDC configuration")
	}
	allowed := make(map[string]bool)
	for _, alg := range c.Algorithms {
		if (alg != "RS256" && alg != "EdDSA") || allowed[alg] {
			return nil, errors.New("invalid OIDC algorithm")
		}
		allowed[alg] = true
	}
	keys := make([]crypto.PublicKey, 0, len(c.PublicKeys))
	for _, der := range c.PublicKeys {
		if len(der) == 0 || len(der) > 8192 {
			return nil, errors.New("invalid OIDC key")
		}
		// ParsePKIXPublicKey may retain the input backing array (Ed25519).
		key, err := x509.ParsePKIXPublicKey(bytes.Clone(der))
		if err != nil {
			return nil, errors.New("invalid OIDC key")
		}
		switch k := key.(type) {
		case *rsa.PublicKey:
			if !allowed["RS256"] || k.N.BitLen() < 2048 || k.N.BitLen() > 8192 || k.E < 3 {
				return nil, errors.New("invalid OIDC key")
			}
		case ed25519.PublicKey:
			if !allowed["EdDSA"] || len(k) != ed25519.PublicKeySize {
				return nil, errors.New("invalid OIDC key")
			}
		default:
			return nil, errors.New("invalid OIDC key")
		}
		keys = append(keys, key)
	}
	algs := append([]string(nil), c.Algorithms...)
	return &Verifier{verifier: core.NewVerifier(c.Issuer, &core.StaticKeySet{PublicKeys: keys}, &core.Config{ClientID: c.ClientID, SupportedSigningAlgs: algs, Now: now}), issuer: c.Issuer, clientID: c.ClientID, now: now}, nil
}

// Verify matches the nonce against the caller's trusted login transaction.
// raw MUST be the id_token returned by the trusted token endpoint after a
// server-side authorization-code exchange, not an arbitrary bearer token.
// expectedNonce MUST come from a cryptographically random, server-side
// state/nonce bound to the initiating browser session and atomically consumed
// exactly once by the caller. This function only compares it; calling Verify
// repeatedly is possible and is NOT replay protection. The caller must also
// complete code exchange, state, redirect and session checks independently.
// max_age/auth_time, acr and at_hash policies are not implemented; flows
// requiring them must not use this verifier as their complete validation.
// Errors intentionally never include token contents or claims.
func (v *Verifier) Verify(ctx context.Context, raw, expectedNonce string) (Identity, error) {
	if ctx == nil {
		return Identity{}, ErrInvalidToken
	}
	if err := ctx.Err(); err != nil {
		return Identity{}, err
	}
	if v == nil || v.verifier == nil || v.now == nil || len(raw) == 0 || len(raw) > maxTokenBytes || len(expectedNonce) == 0 || len(expectedNonce) > 1024 {
		return Identity{}, ErrInvalidToken
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return Identity{}, ErrInvalidToken
	}
	// Reject duplicate JSON keys (including nested objects) and case aliases
	// before any claims are trusted. Never fetch keys or URLs from token headers.
	var objects [2]map[string]json.RawMessage
	for i := 0; i < 2; i++ {
		b, err := base64.RawURLEncoding.DecodeString(parts[i])
		if err != nil {
			return Identity{}, ErrInvalidToken
		}
		if err = uniqueJSON(b); err != nil {
			return Identity{}, ErrInvalidToken
		}
		if err = json.Unmarshal(b, &objects[i]); err != nil || objects[i] == nil {
			return Identity{}, ErrInvalidToken
		}
	}
	for name := range objects[0] {
		for _, key := range []string{"alg", "kid", "typ", "crit", "b64", "jku", "jwk", "x5u", "x5c"} {
			if name != key && strings.EqualFold(name, key) {
				return Identity{}, ErrInvalidToken
			}
		}
	}
	for _, key := range []string{"jku", "jwk", "x5u", "x5c"} {
		if _, present := objects[0][key]; present {
			return Identity{}, ErrInvalidToken
		}
	}
	if rawType, present := objects[0]["typ"]; present {
		var typ string
		if json.Unmarshal(rawType, &typ) != nil || (!strings.EqualFold(typ, "JWT") && !strings.EqualFold(typ, "application/jwt")) {
			return Identity{}, ErrInvalidToken
		}
	}
	for _, key := range []string{"iss", "sub", "aud", "exp", "iat", "nbf", "nonce", "azp"} {
		for name := range objects[1] {
			if name != key && strings.EqualFold(name, key) {
				return Identity{}, ErrInvalidToken
			}
		}
	}
	token, err := v.verifier.Verify(ctx, raw)
	if err != nil {
		if ctx.Err() != nil {
			return Identity{}, ctx.Err()
		}
		return Identity{}, ErrInvalidToken
	}
	if err = ctx.Err(); err != nil {
		return Identity{}, err
	}
	now := v.now()
	// Restrict audience to this sole client. This excludes multi-audience tokens,
	// for which additional audience trust and azp policy would be required.
	if token.Issuer != v.issuer || len(token.Audience) != 1 || token.Audience[0] != v.clientID || !validSubject(token.Subject) || subtle.ConstantTimeCompare([]byte(token.Nonce), []byte(expectedNonce)) != 1 {
		return Identity{}, ErrInvalidToken
	}
	if azp, ok := objects[1]["azp"]; ok {
		var s string
		if json.Unmarshal(azp, &s) != nil || s != v.clientID {
			return Identity{}, ErrInvalidToken
		}
	}
	var iat, exp int64
	if json.Unmarshal(objects[1]["iat"], &iat) != nil || json.Unmarshal(objects[1]["exp"], &exp) != nil || iat <= 0 || exp <= iat || time.Unix(iat, 0).After(now) || !now.Before(time.Unix(exp, 0)) {
		return Identity{}, ErrInvalidToken
	}
	if rawNBF, ok := objects[1]["nbf"]; ok {
		var nbf int64
		if json.Unmarshal(rawNBF, &nbf) != nil || nbf <= 0 || time.Unix(nbf, 0).After(now) {
			return Identity{}, ErrInvalidToken
		}
	}
	return Identity{Issuer: token.Issuer, Subject: token.Subject, ClientID: token.Audience[0]}, nil
}

// OIDC limits sub to 255 ASCII characters. This implementation additionally
// rejects control characters and surrounding whitespace.
func validSubject(s string) bool {
	if s == "" || len(s) > 255 || strings.TrimSpace(s) != s {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// uniqueJSON bounds nesting and rejects duplicate members; JSON null is
// permitted in optional, unrelated claims but required claims are validated.
func uniqueJSON(data []byte) error {
	if !validJSONUnicode(data) {
		return errors.New("invalid JSON unicode")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var value func(int) error
	value = func(depth int) error {
		if depth > 32 {
			return errors.New("JSON too deep")
		}
		tok, err := d.Token()
		if err != nil {
			return err
		}
		switch tok {
		case json.Delim('{'):
			seen := map[string]bool{}
			for d.More() {
				t, e := d.Token()
				if e != nil {
					return e
				}
				s, ok := t.(string)
				if !ok || seen[s] {
					return errors.New("duplicate JSON member")
				}
				seen[s] = true
				if e = value(depth + 1); e != nil {
					return e
				}
			}
			end, e := d.Token()
			if e != nil || end != json.Delim('}') {
				return errors.New("invalid JSON object")
			}
		case json.Delim('['):
			for d.More() {
				if e := value(depth + 1); e != nil {
					return e
				}
			}
			end, e := d.Token()
			if e != nil || end != json.Delim(']') {
				return errors.New("invalid JSON array")
			}
		case json.Delim('}'), json.Delim(']'):
			return errors.New("unexpected delimiter")
		}
		return nil
	}
	if err := value(0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return fmt.Errorf("extra JSON")
	}
	return nil
}

// encoding/json replaces malformed UTF-8 and unmatched surrogate escapes with
// U+FFFD, which can make distinct signed subjects/nonces compare equal. Check
// the raw spelling before asking it to decode JSON strings.
func validJSONUnicode(data []byte) bool {
	if !utf8.Valid(data) {
		return false
	}
	inString := false
	for i := 0; i < len(data); i++ {
		if !inString {
			if data[i] == '"' {
				inString = true
			}
			continue
		}
		if data[i] == '"' {
			inString = false
			continue
		}
		if data[i] != '\\' {
			continue
		}
		i++
		if i >= len(data) {
			return false
		}
		if data[i] != 'u' {
			continue
		}
		if i+4 >= len(data) {
			return false
		}
		unit, ok := hexUnit(data[i+1 : i+5])
		if !ok {
			return false
		}
		i += 4
		if unit >= 0xdc00 && unit <= 0xdfff {
			return false
		}
		if unit >= 0xd800 && unit <= 0xdbff {
			if i+6 >= len(data) || data[i+1] != '\\' || data[i+2] != 'u' {
				return false
			}
			low, ok := hexUnit(data[i+3 : i+7])
			if !ok || low < 0xdc00 || low > 0xdfff {
				return false
			}
			i += 6
		}
	}
	return !inString
}

func hexUnit(p []byte) (uint16, bool) {
	if len(p) != 4 {
		return 0, false
	}
	var n uint16
	for _, b := range p {
		n <<= 4
		switch {
		case b >= '0' && b <= '9':
			n |= uint16(b - '0')
		case b >= 'a' && b <= 'f':
			n |= uint16(b-'a') + 10
		case b >= 'A' && b <= 'F':
			n |= uint16(b-'A') + 10
		default:
			return 0, false
		}
	}
	return n, true
}
