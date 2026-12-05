// Package oryauth integrates Ory Kratos browser flows and session checks.
package oryauth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-kratos/kratos/v2/transport"
	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"github.com/google/uuid"
	ory "github.com/ory/kratos-client-go/v26"
	"switchyard/internal/service/inventory"
)

const (
	maxCookieBytes   = 8192
	maxResponseBytes = 128 << 10
	maxConcurrent    = 16
	timeout          = 3 * time.Second
)

var ErrUnavailable = errors.New("Ory session authentication unavailable")

// Authenticator checks Kratos and holds local session admission for the
// lifetime of a guarded request. Tenant permissions are checked separately.
type Authenticator struct {
	client                *ory.APIClient
	cookieName, namespace string
	slots                 chan struct{}
	sessions              SessionLedger
	cookieProofKey        [sha256.Size]byte
	verifyPeer            func(tls.ConnectionState) error
}

var _ inventory.Authenticator = (*Authenticator)(nil)

// NewProduction returns the production session authenticator for the
// trusted deployment identity, using an HTTPS literal loopback endpoint
// with caller-pinned certificates and a shared local admission ledger.
func NewProduction(endpoint, cookieName, namespace string, roots *x509.CertPool, sessions SessionLedger,
	identityKey []byte, verifyPeer func(tls.ConnectionState) error) (*Authenticator, error) {
	if sessions == nil || len(identityKey) != sha256.Size {
		return nil, ErrUnavailable
	}
	auth, err := newLoopbackWithPeer(endpoint, cookieName, namespace, roots, verifyPeer)
	if err != nil {
		return nil, err
	}
	auth.sessions = sessions
	key := hmac.New(sha256.New, identityKey)
	_, _ = key.Write([]byte("switchyard/session-cookie-proof/v1\x00" + namespace + "\x00" + cookieName))
	key.Sum(auth.cookieProofKey[:0])
	return auth, nil
}

func (a *Authenticator) cookieProof(value string) (proof CookieProof) {
	digest := hmac.New(sha256.New, a.cookieProofKey[:])
	_, _ = digest.Write([]byte(value))
	digest.Sum(proof[:0])
	return proof
}

// newLoopback is the production constructor of this adapter. It accepts
// only HTTPS literal loopback endpoints and caller-pinned certificates.
func newLoopback(endpoint, cookieName, namespace string, roots *x509.CertPool) (*Authenticator, error) {
	return newLoopbackWithPeer(endpoint, cookieName, namespace, roots, nil)
}

func newLoopbackWithPeer(endpoint, cookieName, namespace string, roots *x509.CertPool, verifyPeer func(tls.ConnectionState) error) (*Authenticator, error) {
	u, err := loopbackEndpoint(endpoint)
	if err != nil || roots == nil || !validCookieName(cookieName) || !validNamespace(namespace) {
		return nil, ErrUnavailable
	}
	base := "https://" + u.Host
	baseTransport := &http.Transport{
		Proxy:                  nil,
		DialContext:            (&net.Dialer{Timeout: timeout}).DialContext,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots.Clone(), VerifyConnection: verifyPeer},
		TLSHandshakeTimeout:    timeout,
		ResponseHeaderTimeout:  timeout,
		MaxResponseHeaderBytes: 32 << 10,
		DisableCompression:     true,
		IdleConnTimeout:        30 * time.Second,
	}
	client := &http.Client{Transport: &boundedTransport{base: baseTransport, expectedHost: u.Host}, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	cfg := ory.NewConfiguration()
	cfg.Servers = ory.ServerConfigurations{{URL: base}}
	cfg.OperationServers = nil
	cfg.HTTPClient = client
	cfg.Debug = false
	return &Authenticator{client: ory.NewAPIClient(cfg), cookieName: cookieName, namespace: namespace,
		slots: make(chan struct{}, maxConcurrent), verifyPeer: verifyPeer}, nil
}

// CheckProductionPeer confirms a configured public credential before the
// control plane accepts requests. Both request transports also verify it.
func CheckProductionPeer(ctx context.Context, endpoint string, roots *x509.CertPool, verifyPeer func(tls.ConnectionState) error) error {
	u, err := loopbackEndpoint(endpoint)
	if err != nil || roots == nil || verifyPeer == nil {
		return ErrUnavailable
	}
	dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: timeout}, Config: &tls.Config{
		MinVersion: tls.VersionTLS12, RootCAs: roots.Clone(), VerifyConnection: verifyPeer,
	}}
	bounded, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := dialer.DialContext(bounded, "tcp", u.Host)
	if err != nil {
		return ErrUnavailable
	}
	conn.Close()
	return nil
}

func loopbackEndpoint(endpoint string) (*url.URL, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.ForceQuery ||
		u.Fragment != "" || (u.Path != "" && u.Path != "/") || u.RawPath != "" {
		return nil, ErrUnavailable
	}
	host, port, err := net.SplitHostPort(u.Host)
	ip := net.ParseIP(host)
	if err != nil || ip == nil || !ip.IsLoopback() || port == "" {
		return nil, ErrUnavailable
	}
	return u, nil
}

// Authenticate accepts only the request's designated cookie from a trusted
// in-process Go-Kratos HTTP server over direct TLS. Server and handler code in
// this process is trusted; this is not an in-process isolation mechanism.
func (a *Authenticator) Authenticate(ctx context.Context) (inventory.Principal, error) {
	if ctx == nil || a == nil || a.client == nil || a.slots == nil || !validCookieName(a.cookieName) || !validNamespace(a.namespace) {
		return inventory.Principal{}, ErrUnavailable
	}
	if err := ctx.Err(); err != nil {
		return inventory.Principal{}, err
	}
	tr, ok := transport.FromServerContext(ctx)
	if !ok {
		return inventory.Principal{}, inventory.ErrUnauthenticated
	}
	httpTransport, ok := tr.(*khttp.Transport)
	if !ok || httpTransport == nil || httpTransport.Request() == nil || httpTransport.Request().TLS == nil {
		return inventory.Principal{}, inventory.ErrUnauthenticated
	}
	session, err := a.requestSession(httpTransport.Request().WithContext(ctx))
	if err != nil {
		return inventory.Principal{}, err
	}
	if a.sessions != nil {
		guard, _ := ctx.Value(sessionRequestKey{}).(*sessionRequest)
		if guard == nil || guard.auth != a || guard.release != nil {
			return inventory.Principal{}, ErrUnavailable
		}
		release, err := a.sessions.Hold(ctx, session)
		if err != nil {
			if errors.Is(err, ErrInactive) {
				return inventory.Principal{}, inventory.ErrUnauthenticated
			}
			return inventory.Principal{}, err
		}
		if release == nil {
			return inventory.Principal{}, ErrUnavailable
		}
		guard.release = release
		guard.account = session.Account
		guard.session = session
	}
	id, err := LocalPrincipalID(a.namespace, session.IdentityID)
	if err != nil {
		return inventory.Principal{}, err
	}
	return inventory.Principal{ID: id}, nil
}

func (a *Authenticator) requestSession(r *http.Request) (SessionRef, error) {
	value, ok := extractCookie(r.Header.Values("Cookie"), a.cookieName)
	if !ok {
		return SessionRef{}, inventory.ErrUnauthenticated
	}
	return a.lookupSession(r.Context(), value)
}

func (a *Authenticator) lookupSession(ctx context.Context, value string) (SessionRef, error) {
	select {
	case a.slots <- struct{}{}:
	default:
		return SessionRef{}, ErrUnavailable
	}
	defer func() { <-a.slots }()
	bounded, cancel := context.WithTimeout(noValuesContext{ctx}, timeout)
	defer cancel()
	session, response, err := a.client.FrontendAPI.ToSession(bounded).Cookie(a.cookieName + "=" + value).Execute()
	if bounded.Err() != nil {
		return SessionRef{}, bounded.Err()
	}
	if errors.Is(err, errWhoamiUnauthorized) && a.sessions != nil {
		inactive, proofErr := a.sessions.CookieInactive(bounded, a.cookieProof(value))
		if proofErr == nil && bounded.Err() == nil && inactive {
			return SessionRef{}, inventory.ErrUnauthenticated
		}
	}
	if err != nil || response == nil || response.StatusCode != http.StatusOK {
		return SessionRef{}, ErrUnavailable
	}
	return checkedSession(session, a.sessions != nil)
}

func checkedSession(session *ory.Session, requireAccount bool) (SessionRef, error) {
	if session == nil || session.Active == nil || !*session.Active || session.ExpiresAt == nil || !time.Now().Before(*session.ExpiresAt) || session.Identity == nil || session.Identity.State == nil || *session.Identity.State != "active" || session.AuthenticatorAssuranceLevel == nil {
		return SessionRef{}, ErrUnavailable
	}
	level := string(*session.AuthenticatorAssuranceLevel)
	if level != "aal1" && level != "aal2" && level != "aal3" {
		return SessionRef{}, ErrUnavailable
	}
	if !canonicalUUID(session.Id) || !canonicalUUID(session.Identity.Id) {
		return SessionRef{}, ErrUnavailable
	}
	traits, _ := session.Identity.Traits.(map[string]any)
	account, _ := traits["username"].(string)
	if requireAccount && !validAccount(account) {
		return SessionRef{}, ErrUnavailable
	}
	return SessionRef{ID: session.Id, IdentityID: session.Identity.Id, Account: account, ExpiresAt: *session.ExpiresAt}, nil
}

// Prevent caller-supplied context values from changing the SDK's server URL.
type noValuesContext struct{ context.Context }

func (noValuesContext) Value(any) any { return nil }

func validCookieName(value string) bool {
	if len(value) == 0 || len(value) > 128 {
		return false
	}
	c := &http.Cookie{Name: value, Value: "x"}
	return c.Valid() == nil
}
func validNamespace(value string) bool {
	if len(value) == 0 || len(value) > 256 || !utf8.ValidString(value) || strings.TrimSpace(value) != value {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
func canonicalUUID(value string) bool {
	u, err := uuid.Parse(value)
	return err == nil && u != uuid.Nil && u.String() == value
}

// LocalPrincipalID maps a verified Kratos identity from the configured
// namespace to the actor ID stored in grants. It does not authenticate input.
func LocalPrincipalID(namespace, identityID string) (string, error) {
	if !validNamespace(namespace) || !canonicalUUID(identityID) {
		return "", ErrUnavailable
	}
	return principal(namespace, identityID), nil
}
func principal(namespace, id string) string {
	h := sha256.New()
	_, _ = h.Write([]byte("switchyard/ory-principal/v1"))
	for _, item := range []string{namespace, id} {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(item)))
		_, _ = h.Write(n[:])
		_, _ = h.Write([]byte(item))
	}
	return "ory:v1:" + hex.EncodeToString(h.Sum(nil))
}
func extractCookie(lines []string, name string) (string, bool) {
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
		for _, c := range cookies {
			if c.Name == name {
				count++
				if c.Quoted {
					return "", false
				}
				value = c.Value
			}
		}
	}
	return value, count == 1 && len(value) > 0 && len(value) <= 4096
}
