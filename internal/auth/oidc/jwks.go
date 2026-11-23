package oidc

import (
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"strings"

	jose "github.com/go-jose/go-jose/v4"
)

const maxJWKSBytes = 256 << 10
const maxJWKBytes = 32 << 10
const maxJWKSKeys = 64

var errInvalidJWKS = errors.New("invalid JWKS snapshot")

// NewFromJWKS builds an immutable verifier from an externally trusted JWKS
// snapshot. The caller must authenticate and provision the entire snapshot;
// parsing it does not establish trust. No discovery, network access, refresh,
// or automatic retention of old keys is performed. Replace the verifier to
// install a new snapshot. All imported keys are trusted equally: the existing
// static verifier does not bind the JWT kid to an individual imported key.
// PublicKeys must be empty; Algorithms remains the explicit local allowlist.
func NewFromJWKS(c Config, snapshot []byte) (*Verifier, error) {
	if len(c.PublicKeys) != 0 || len(snapshot) == 0 || len(snapshot) > maxJWKSBytes || uniqueJSON(snapshot) != nil {
		return nil, errInvalidJWKS
	}
	allowed := map[string]bool{}
	for _, alg := range c.Algorithms {
		if (alg != "RS256" && alg != "EdDSA") || allowed[alg] {
			return nil, errInvalidJWKS
		}
		allowed[alg] = true
	}
	if len(allowed) == 0 {
		return nil, errInvalidJWKS
	}
	var document map[string]json.RawMessage
	if json.Unmarshal(snapshot, &document) != nil || document == nil || aliases(document, []string{"keys"}) {
		return nil, errInvalidJWKS
	}
	var rawKeys []json.RawMessage
	if json.Unmarshal(document["keys"], &rawKeys) != nil || len(rawKeys) == 0 || len(rawKeys) > maxJWKSKeys {
		return nil, errInvalidJWKS
	}
	seenKids := map[string]bool{}
	var hasEncryption, hasUnspecifiedUse bool
	for _, raw := range rawKeys {
		if len(raw) == 0 || len(raw) > maxJWKBytes {
			return nil, errInvalidJWKS
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil || fields == nil || aliases(fields, []string{"kty", "kid", "use", "key_ops", "alg", "n", "e", "crv", "x", "y", "d", "p", "q", "dp", "dq", "qi", "oth", "k", "x5c", "x5u", "x5t", "x5t#S256"}) {
			return nil, errInvalidJWKS
		}
		// Check before JOSE parsing: private RSA keys can be expensive to parse.
		for _, name := range []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"} {
			if _, ok := fields[name]; ok {
				return nil, errInvalidJWKS
			}
		}
		var kid, use, alg, kty string
		for name, dst := range map[string]*string{"kid": &kid, "use": &use, "alg": &alg, "kty": &kty} {
			if value, ok := fields[name]; ok {
				if string(value) == "null" || json.Unmarshal(value, dst) != nil || len(*dst) > 256 || strings.TrimSpace(*dst) != *dst {
					return nil, errInvalidJWKS
				}
			}
		}
		if kid == "" || strings.ContainsFunc(kid, func(r rune) bool { return r < 0x20 || r == 0x7f }) || seenKids[kid] || kty == "" {
			return nil, errInvalidJWKS
		}
		seenKids[kid] = true
		if use != "" && use != "sig" && use != "enc" {
			return nil, errInvalidJWKS
		}
		var ops []string
		if value, ok := fields["key_ops"]; ok {
			if string(value) == "null" || json.Unmarshal(value, &ops) != nil || len(ops) == 0 || len(ops) > 8 {
				return nil, errInvalidJWKS
			}
			seen := map[string]bool{}
			for _, op := range ops {
				if op == "" || len(op) > 32 || seen[op] {
					return nil, errInvalidJWKS
				}
				seen[op] = true
			}
		}
		if use == "enc" {
			hasEncryption = true
			for _, op := range ops {
				if op == "sign" || op == "verify" {
					return nil, errInvalidJWKS
				}
			}
			continue
		}
		if len(ops) != 0 && (len(ops) != 1 || ops[0] != "verify") {
			return nil, errInvalidJWKS
		}
		// Explicitly unselected algorithms are not imported; they cannot widen
		// the caller's allowlist. A provider can publish multiple algorithms.
		if alg != "" && !allowed[alg] {
			continue
		}
		expected := ""
		switch kty {
		case "RSA":
			expected = "RS256"
		case "OKP":
			expected = "EdDSA"
		default:
			if alg != "" && allowed[alg] {
				return nil, errInvalidJWKS
			}
			continue
		}
		if alg != "" && alg != expected {
			return nil, errInvalidJWKS
		}
		if !allowed[expected] {
			continue
		}
		if use == "" {
			hasUnspecifiedUse = true
		}
		// Certificate URLs are never fetched. Refuse them on selected keys so
		// their meaning cannot be mistaken for a verified certificate source.
		if _, ok := fields["x5u"]; ok {
			return nil, errInvalidJWKS
		}
		var key jose.JSONWebKey
		if json.Unmarshal(raw, &key) != nil || !key.Valid() || !key.IsPublic() {
			return nil, errInvalidJWKS
		}
		switch k := key.Key.(type) {
		case *rsa.PublicKey:
			if expected != "RS256" || k.N == nil || k.N.BitLen() < 2048 || k.N.BitLen() > 4096 || k.E < 3 || k.E%2 == 0 {
				return nil, errInvalidJWKS
			}
		case ed25519.PublicKey:
			if expected != "EdDSA" || len(k) != ed25519.PublicKeySize {
				return nil, errInvalidJWKS
			}
		default:
			return nil, errInvalidJWKS
		}
		der, err := x509.MarshalPKIXPublicKey(key.Key)
		if err != nil || len(c.PublicKeys) >= maxKeys {
			return nil, errInvalidJWKS
		}
		c.PublicKeys = append(c.PublicKeys, der)
	}
	if len(c.PublicKeys) == 0 || (hasEncryption && hasUnspecifiedUse) {
		return nil, errInvalidJWKS
	}
	return New(c)
}

func aliases(fields map[string]json.RawMessage, reserved []string) bool {
	for name := range fields {
		for _, canonical := range reserved {
			if name != canonical && strings.EqualFold(name, canonical) {
				return true
			}
		}
	}
	return false
}
