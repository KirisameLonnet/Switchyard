package sessionpg

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"switchyard/internal/adapters/postgres"
	"switchyard/internal/auth/login"
	"switchyard/internal/auth/oidc"
	"switchyard/internal/auth/sessionauth"
)

type readerFunc func(context.Context, login.Digest) (login.Session, error)

func (f readerFunc) Get(ctx context.Context, id login.Digest) (login.Session, error) {
	return f(ctx, id)
}

type cycleError struct{}

func (cycleError) Error() string   { return "cycle" }
func (e cycleError) Unwrap() error { return e }

func TestReaderMapping(t *testing.T) {
	id := login.Digest{1}
	session := login.Session{ID: id, Identity: oidc.Identity{Issuer: "https://issuer.test", Subject: "subject", ClientID: "client"}, ExpiresAt: time.Now().Add(time.Hour)}
	tests := []struct {
		name      string
		result    login.Session
		err, want error
	}{
		{"active", session, nil, nil},
		{"inactive", login.Session{}, postgres.ErrSessionInactive, sessionauth.ErrInactive},
		{"wrapped inactive", login.Session{}, fmt.Errorf("wrapped: %w", postgres.ErrSessionInactive), sessionauth.ErrInactive},
		{"single cause joined", login.Session{}, errors.Join(postgres.ErrSessionInactive), sessionauth.ErrInactive},
		{"mixed causes", login.Session{}, errors.Join(postgres.ErrSessionInactive, errors.New("secret backend details")), sessionauth.ErrUnavailable},
		{"unknown", login.Session{}, errors.New("secret backend details"), sessionauth.ErrUnavailable},
		{"contradictory inactive", session, postgres.ErrSessionInactive, sessionauth.ErrUnavailable},
		{"contradictory backend", session, errors.New("secret"), sessionauth.ErrUnavailable},
		{"cyclic wrapper", login.Session{}, cycleError{}, sessionauth.ErrUnavailable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			a, err := New(readerFunc(func(_ context.Context, got login.Digest) (login.Session, error) {
				calls++
				if got != id {
					t.Fatal("wrong digest")
				}
				return tt.result, tt.err
			}))
			if err != nil {
				t.Fatal(err)
			}
			got, err := a.Get(context.Background(), id)
			if err != tt.want || calls != 1 {
				t.Fatalf("unexpected result: %v", err)
			}
			if err == nil && got != session {
				t.Fatal("session not preserved")
			}
			if err != nil && (got != (login.Session{}) || strings.Contains(err.Error(), "secret")) {
				t.Fatal("error leaked backend data")
			}
		})
	}
}

func TestReaderCancellationAndNil(t *testing.T) {
	var nilReader readerFunc
	if _, err := New(nilReader); err != sessionauth.ErrUnavailable {
		t.Fatal("typed nil accepted")
	}
	var a *Adapter
	if _, err := a.Get(context.Background(), login.Digest{}); err != sessionauth.ErrUnavailable {
		t.Fatal("nil adapter accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	a, err := New(readerFunc(func(context.Context, login.Digest) (login.Session, error) {
		calls++
		cancel()
		return login.Session{ID: login.Digest{1}}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = a.Get(nil, login.Digest{}); err != sessionauth.ErrUnavailable || calls != 0 {
		t.Fatal("nil context accepted")
	}
	got, err := a.Get(ctx, login.Digest{1})
	if err != context.Canceled || got != (login.Session{}) || calls != 1 {
		t.Fatal("in-flight cancellation lost")
	}
	if _, err = a.Get(ctx, login.Digest{}); err != context.Canceled || calls != 1 {
		t.Fatal("canceled context reached reader")
	}
}
