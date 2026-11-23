// Package sessionpg bridges PostgreSQL session lookup errors to the restricted
// HTTP session authenticator. It does not create or configure a database.
package sessionpg

import (
	"context"
	"reflect"

	"switchyard/internal/adapters/postgres"
	"switchyard/internal/auth/login"
	"switchyard/internal/auth/sessionauth"
)

// Reader supplies PostgreSQL-compatible session reads. Backends must honor the
// supplied context and return a zero session on every error.
type Reader interface {
	Get(context.Context, login.Digest) (login.Session, error)
}

// Adapter maps only definitive inactive outcomes. It supplies no session
// integrity, revocation, primary-database or restore-safety guarantees of its
// own; those remain the injected reader's responsibility.
type Adapter struct{ reader Reader }

var _ sessionauth.Reader = (*Adapter)(nil)
var _ Reader = (*postgres.SessionStore)(nil)

// New wraps an already configured reader and never opens a database. In
// particular, it does not enable a production PostgreSQL constructor.
func New(reader Reader) (*Adapter, error) {
	if isNil(reader) {
		return nil, sessionauth.ErrUnavailable
	}
	return &Adapter{reader: reader}, nil
}

func (a *Adapter) Get(ctx context.Context, id login.Digest) (login.Session, error) {
	if ctx == nil || a == nil || isNil(a.reader) {
		return login.Session{}, sessionauth.ErrUnavailable
	}
	if err := ctx.Err(); err != nil {
		return login.Session{}, err
	}
	session, err := a.reader.Get(ctx, id)
	if ctx.Err() != nil {
		return login.Session{}, ctx.Err()
	}
	if err == nil {
		return session, nil
	}
	if session != (login.Session{}) {
		return login.Session{}, sessionauth.ErrUnavailable
	}
	if onlyInactive(err) {
		return login.Session{}, sessionauth.ErrInactive
	}
	return login.Session{}, sessionauth.ErrUnavailable
}

// Reject mixed-cause chains and bound traversal even for malformed wrappers.
func onlyInactive(err error) bool {
	for depth := 0; err != nil && depth < 32; depth++ {
		if isNil(err) {
			return false
		}
		if err == postgres.ErrSessionInactive {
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

func isNil(value any) bool {
	if value == nil {
		return true
	}
	v := reflect.ValueOf(value)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	default:
		return false
	}
}
