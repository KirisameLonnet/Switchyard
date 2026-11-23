// Package sessionauth provides a restricted HTTP session adapter for local
// integration. It has no production session store or restore-safe trust root.
package sessionauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-kratos/kratos/v2/transport"
	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"switchyard/internal/auth/login"
	"switchyard/internal/service/inventory"
)

const sessionCookie = "__Host-switchyard-session"
const maxCookieBytes = 32 << 10

// ErrInactive means definitively missing, expired or revoked. A reader must
// not wrap backend failures or uncertain outcomes as this sentinel.
var ErrInactive = errors.New("session inactive")
var ErrUnavailable = errors.New("session authentication unavailable")

// Reader must verify record integrity and expiry at an authoritative store and
// map only definitive missing/expired/revoked results to ErrInactive. It must
// not cache successful reads or claim rollback-safe revocation without an
// independent, non-rollbackable trust root and an atomic read fence. A failed
// read must return a zero session; a result together with an error is unknown.
type Reader interface {
	Get(context.Context, login.Digest) (login.Session, error)
}

// Authenticator authenticates a browser for a read-only service. It neither
// decides permissions nor binds identities to tenants. It is not a production
// authenticator: no independent recovery epoch or session trust root is wired.
type Authenticator struct {
	reader           Reader
	issuer, clientID string
}

var _ inventory.Authenticator = (*Authenticator)(nil)

// NewRestricted constructs an integration-only adapter. Configured issuer and
// client ID are trusted deployment values, not derived from a request. Only
// direct HTTPS transport is supported; proxy identity headers are not trusted.
// The process constructing the Kratos server and handlers must be trusted:
// the transport check does not authenticate code running in the same process.
func NewRestricted(reader Reader, issuer, clientID string) (*Authenticator, error) {
	if isNil(reader) || !validIssuer(issuer) || !validClientID(clientID) {
		return nil, ErrUnavailable
	}
	return &Authenticator{reader: reader, issuer: issuer, clientID: clientID}, nil
}

func (a *Authenticator) Authenticate(ctx context.Context) (inventory.Principal, error) {
	if ctx == nil || a == nil || isNil(a.reader) || !validIssuer(a.issuer) || !validClientID(a.clientID) {
		return inventory.Principal{}, ErrUnavailable
	}
	if err := ctx.Err(); err != nil {
		return inventory.Principal{}, err
	}
	tr, ok := transport.FromServerContext(ctx)
	if !ok {
		return inventory.Principal{}, inventory.ErrUnauthenticated
	}
	// Reject arbitrary Transporter implementations. Kratos server construction
	// and in-process context handling remain trusted; a same-process attacker
	// can reuse a real transport, so this is not an in-process security boundary.
	httpTransport, ok := tr.(*khttp.Transport)
	if !ok || httpTransport == nil || httpTransport.Kind() != transport.KindHTTP {
		return inventory.Principal{}, inventory.ErrUnauthenticated
	}
	request := httpTransport.Request()
	if request == nil || request.TLS == nil {
		return inventory.Principal{}, inventory.ErrUnauthenticated
	}
	raw, ok := sessionValue(request.Header.Values("Cookie"))
	if !ok {
		return inventory.Principal{}, inventory.ErrUnauthenticated
	}
	id := login.Digest(sha256.Sum256([]byte(raw)))
	session, err := a.reader.Get(ctx, id)
	if ctx.Err() != nil {
		return inventory.Principal{}, ctx.Err()
	}
	if err != nil {
		if session != (login.Session{}) {
			return inventory.Principal{}, ErrUnavailable
		}
		if onlyInactive(err) {
			return inventory.Principal{}, inventory.ErrUnauthenticated
		}
		return inventory.Principal{}, ErrUnavailable
	}
	identity := session.Identity
	if session.ID != id || session.ExpiresAt.IsZero() || !time.Now().Before(session.ExpiresAt) || identity.Issuer != a.issuer || identity.ClientID != a.clientID || !validSubject(identity.Subject) {
		return inventory.Principal{}, ErrUnavailable
	}
	return inventory.Principal{ID: principalID(identity.Issuer, identity.Subject)}, nil
}

func sessionValue(lines []string) (string, bool) {
	var value string
	count, size := 0, 0
	for _, line := range lines {
		size += len(line)
		if size > maxCookieBytes {
			return "", false
		}
		cookies, err := http.ParseCookie(line)
		if err != nil {
			return "", false
		}
		for _, cookie := range cookies {
			if cookie.Name == sessionCookie {
				count++
				if cookie.Quoted {
					return "", false
				}
				value = cookie.Value
			}
		}
	}
	if count != 1 || len(value) != 43 {
		return "", false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(decoded) != 32 || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return "", false
	}
	return value, true
}

// principalID is a domain-separated, length-delimited mapping. Issuer and
// subject are exact verified bytes; email and tenant never participate.
func principalID(issuer, subject string) string {
	h := sha256.New()
	_, _ = h.Write([]byte("switchyard/oidc-principal/v1"))
	for _, value := range []string{issuer, subject} {
		var length [8]byte
		binary.BigEndian.PutUint64(length[:], uint64(len(value)))
		_, _ = h.Write(length[:])
		_, _ = h.Write([]byte(value))
	}
	return "oidc:v1:" + hex.EncodeToString(h.Sum(nil))
}

func validIssuer(value string) bool {
	if !validText(value, 2048) {
		return false
	}
	u, err := url.Parse(value)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && !strings.Contains(value, "#")
}
func validClientID(value string) bool { return validText(value, 1024) }
func validText(value string, limit int) bool {
	if len(value) == 0 || len(value) > limit || !utf8.ValidString(value) || strings.TrimSpace(value) != value {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
func validSubject(s string) bool {
	if len(s) == 0 || len(s) > 255 || strings.TrimSpace(s) != s {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}
func isNil(value any) bool {
	if value == nil {
		return true
	}
	v := reflect.ValueOf(value)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	}
	return false
}
func onlyInactive(err error) bool {
	for depth := 0; err != nil && depth < 32; depth++ {
		if err == ErrInactive {
			return true
		}
		if multi, ok := err.(interface{ Unwrap() []error }); ok {
			causes := multi.Unwrap()
			if len(causes) != 1 {
				return false
			}
			err = causes[0]
			continue
		}
		wrapped, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = wrapped.Unwrap()
	}
	return false
}
