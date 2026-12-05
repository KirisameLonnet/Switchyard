package oryauth

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"time"
)

// ErrInactive is a definitive mismatch, revocation or expired admission.
var ErrInactive = errors.New("local session admission is inactive")

// SessionRef identifies a session verified by the pinned Kratos deployment.
// It carries no raw browser cookie or session token.
type SessionRef struct {
	ID         string
	IdentityID string
	Account    string
	ExpiresAt  time.Time
}

// CookieProof is a keyed digest of the browser cookie verified at admission.
type CookieProof [sha256.Size]byte

// SessionLedger binds admission to the credential generation observed before
// the password request. The account and admission must be checked together.
type SessionLedger interface {
	LoginVersion(context.Context, string) (int64, error)
	Register(context.Context, SessionRef, int64, CookieProof) error
	CookieInactive(context.Context, CookieProof) (bool, error)
	Hold(context.Context, SessionRef) (release func(), err error)
	Revoke(context.Context, SessionRef) error
	BeginPasswordChange(context.Context, SessionRef, string) error
	FinishPasswordChange(ctx context.Context, session SessionRef, flow string, applied bool) error
}

type sessionRequestKey struct{}

type sessionRequest struct {
	auth    *Authenticator
	release func()
	account string
	session SessionRef
}

// GuardHTTP keeps any acquired session lease until the service handler
// finishes. Authentication still runs inside each route before the service
// checks authorization and uses the protected store.
func (a *Authenticator) GuardHTTP(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		guard := &sessionRequest{auth: a}
		defer func() {
			if guard.release != nil {
				guard.release()
			}
		}()
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sessionRequestKey{}, guard)))
	})
}

// AuthenticatedDisplayName is available only after this request acquired a
// locally admitted session lease. It does not perform a second authentication.
func (a *Authenticator) AuthenticatedDisplayName(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	guard, _ := ctx.Value(sessionRequestKey{}).(*sessionRequest)
	if guard == nil || guard.auth != a || guard.release == nil {
		return ""
	}
	return guard.account
}
