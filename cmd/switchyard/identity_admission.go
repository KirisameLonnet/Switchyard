package main

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"switchyard/internal/adapters/postgres"
	"switchyard/internal/domain"
)

type identityAdmission struct {
	pool   *pgxpool.Pool
	active func(context.Context) error
}

type identityOriginReader interface {
	IdentityOrigin() (domain.IdentityOrigin, bool)
}

func verifyProductIdentity(ctx context.Context, pool *pgxpool.Pool, namespace string, reader identityOriginReader) error {
	origin, bound := reader.IdentityOrigin()
	if !bound {
		return nil
	}
	actual, err := postgres.ReadProductIdentityDatabase(ctx, pool)
	if err != nil || actual != origin.Product || namespace != "" && namespace != origin.PrincipalBinding {
		return errors.New("product identity database does not match the issued authority")
	}
	return nil
}

func (a identityAdmission) hold(ctx context.Context) (func(), error) {
	return a.enter(ctx, postgres.HoldIdentityOperation)
}

func (a identityAdmission) holdAccessChange(ctx context.Context) (func(), error) {
	return a.enter(ctx, postgres.HoldAccessAdministration)
}

func (a identityAdmission) enter(ctx context.Context, hold func(context.Context, *pgxpool.Pool) (func(), error)) (func(), error) {
	if err := a.active(ctx); err != nil {
		return nil, err
	}
	release, err := hold(ctx, a.pool)
	if err != nil {
		return nil, err
	}
	// The maintenance barrier may have closed while we were waiting for
	// the database. Any admitted operation keeps the shared lock until
	// its PostgreSQL and Kratos actions have returned.
	if err := a.active(ctx); err != nil {
		release()
		return nil, err
	}
	return release, nil
}

func (a identityAdmission) guard(next http.Handler) http.Handler {
	return guardIdentityOperation(next, a.hold)
}

func (a identityAdmission) guardAccessChange(next http.Handler) http.Handler {
	return guardIdentityOperation(next, a.holdAccessChange)
}

func guardIdentityOperation(next http.Handler, hold func(context.Context) (func(), error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		release, err := hold(ctx)
		cancel()
		if err != nil {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Referrer-Policy", "no-referrer")
			http.Error(w, "Identity service unavailable", http.StatusServiceUnavailable)
			return
		}
		defer release()
		next.ServeHTTP(w, r)
	})
}
