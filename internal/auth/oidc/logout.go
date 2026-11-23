package oidc

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const logoutEvent = "http://schemas.openid.net/event/backchannel-logout"

// MaxLogoutTokenAge bounds how long a signed logout assertion can be accepted.
// This verifier intentionally uses a stricter age limit than the OIDC minimum.
const MaxLogoutTokenAge = 5 * time.Minute

var ErrInvalidLogoutToken = errors.New("invalid logout token")

// LogoutEvidence contains verified token claims only. It does not consume a
// token, establish account status, remove any session, or prove revocation.
// When SessionID is empty, Subject identifies all sessions for that subject;
// when both are present a future consumer must bind both to the same session.
// A durable replay ledger and ordering against session creation are required
// before any consumer can safely act on this evidence.
type LogoutEvidence struct {
	Issuer, ClientID, Subject, SessionID, TokenID string
	IssuedAt, ExpiresAt                           time.Time
}

// VerifyLogout checks a bounded logout token offline using pinned keys and the
// verifier's issuer/client binding. It does not implement an HTTP endpoint or
// any session/authorization mutation. Key freshness, event delivery, durable
// replay prevention, recovery and account-disable propagation remain external.
// A token is not returned in errors, and the evidence must not be treated as
// proof that a user or a session was revoked.
func (v *Verifier) VerifyLogout(ctx context.Context, raw string) (LogoutEvidence, error) {
	if ctx == nil {
		return LogoutEvidence{}, ErrInvalidLogoutToken
	}
	if err := ctx.Err(); err != nil {
		return LogoutEvidence{}, err
	}
	if v == nil || v.verifier == nil || v.now == nil || len(raw) == 0 || len(raw) > maxTokenBytes {
		return LogoutEvidence{}, ErrInvalidLogoutToken
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return LogoutEvidence{}, ErrInvalidLogoutToken
	}
	var objects [2]map[string]json.RawMessage
	for i := 0; i < 2; i++ {
		decoded, err := base64.RawURLEncoding.DecodeString(parts[i])
		if err != nil || uniqueJSON(decoded) != nil || json.Unmarshal(decoded, &objects[i]) != nil || objects[i] == nil {
			return LogoutEvidence{}, ErrInvalidLogoutToken
		}
	}
	if hasAliases(objects[0], []string{"alg", "kid", "typ", "crit", "b64", "jku", "jwk", "x5u", "x5c"}) || hasAliases(objects[1], []string{"iss", "sub", "aud", "exp", "iat", "nbf", "nonce", "azp", "jti", "sid", "events"}) {
		return LogoutEvidence{}, ErrInvalidLogoutToken
	}
	for _, key := range []string{"jku", "jwk", "x5u", "x5c"} {
		if _, present := objects[0][key]; present {
			return LogoutEvidence{}, ErrInvalidLogoutToken
		}
	}
	if rawType, present := objects[0]["typ"]; present {
		var typ string
		if json.Unmarshal(rawType, &typ) != nil || !(strings.EqualFold(typ, "JWT") || strings.EqualFold(typ, "application/jwt") || strings.EqualFold(typ, "logout+jwt") || strings.EqualFold(typ, "application/logout+jwt")) {
			return LogoutEvidence{}, ErrInvalidLogoutToken
		}
	}
	if _, present := objects[1]["nonce"]; present {
		return LogoutEvidence{}, ErrInvalidLogoutToken
	}
	var events map[string]json.RawMessage
	if json.Unmarshal(objects[1]["events"], &events) != nil || events == nil || hasAliases(events, []string{logoutEvent}) {
		return LogoutEvidence{}, ErrInvalidLogoutToken
	}
	var event map[string]json.RawMessage
	if json.Unmarshal(events[logoutEvent], &event) != nil || event == nil {
		return LogoutEvidence{}, ErrInvalidLogoutToken
	}
	for _, field := range []string{"sub", "sid"} {
		if data, present := objects[1][field]; present {
			var value string
			if json.Unmarshal(data, &value) != nil || !validLogoutID(value) || (field == "sub" && !validSubject(value)) {
				return LogoutEvidence{}, ErrInvalidLogoutToken
			}
		}
	}
	if data, present := objects[1]["azp"]; present {
		var value string
		if json.Unmarshal(data, &value) != nil || value != v.clientID {
			return LogoutEvidence{}, ErrInvalidLogoutToken
		}
	}
	var iat, exp int64
	if json.Unmarshal(objects[1]["iat"], &iat) != nil || json.Unmarshal(objects[1]["exp"], &exp) != nil || iat <= 0 || exp <= iat {
		return LogoutEvidence{}, ErrInvalidLogoutToken
	}
	now := v.now()
	issued, expires := time.Unix(iat, 0), time.Unix(exp, 0)
	if !validLogoutTime(issued, expires, now) {
		return LogoutEvidence{}, ErrInvalidLogoutToken
	}
	var notBefore time.Time
	if data, present := objects[1]["nbf"]; present {
		var nbf int64
		if json.Unmarshal(data, &nbf) != nil || nbf <= 0 || time.Unix(nbf, 0).After(now) {
			return LogoutEvidence{}, ErrInvalidLogoutToken
		}
		notBefore = time.Unix(nbf, 0)
	}
	verified, err := v.verifier.VerifyLogout(ctx, raw)
	if err != nil {
		if ctx.Err() != nil {
			return LogoutEvidence{}, ctx.Err()
		}
		return LogoutEvidence{}, ErrInvalidLogoutToken
	}
	if err = ctx.Err(); err != nil {
		return LogoutEvidence{}, err
	}
	// Signature verification takes time; do not return evidence that expired
	// (or became too old) while the cryptographic checks were running.
	now = v.now()
	if !validLogoutTime(issued, expires, now) || (!notBefore.IsZero() && notBefore.After(now)) {
		return LogoutEvidence{}, ErrInvalidLogoutToken
	}
	if verified.Issuer != v.issuer || len(verified.Audience) != 1 || verified.Audience[0] != v.clientID || !validLogoutID(verified.TokenID) || (verified.Subject == "" && verified.SessionID == "") {
		return LogoutEvidence{}, ErrInvalidLogoutToken
	}
	return LogoutEvidence{Issuer: verified.Issuer, ClientID: verified.Audience[0], Subject: verified.Subject, SessionID: verified.SessionID, TokenID: verified.TokenID, IssuedAt: issued, ExpiresAt: expires}, nil
}

func validLogoutTime(issued, expires, now time.Time) bool {
	return !issued.After(now) && !issued.Before(now.Add(-MaxLogoutTokenAge)) && now.Before(expires)
}

func hasAliases(values map[string]json.RawMessage, keys []string) bool {
	for name := range values {
		for _, key := range keys {
			if name != key && strings.EqualFold(name, key) {
				return true
			}
		}
	}
	return false
}

func validLogoutID(value string) bool {
	if len(value) == 0 || len(value) > 1024 || !utf8.ValidString(value) || strings.TrimSpace(value) != value {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
