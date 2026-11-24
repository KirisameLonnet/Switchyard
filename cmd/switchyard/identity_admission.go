package main

import (
	"context"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"switchyard/internal/adapters/postgres"
)

type identityAdmission struct {
	pool   *pgxpool.Pool
	active func(context.Context) error
}

func (a identityAdmission) hold(ctx context.Context) (func(), error) {
	if err := a.active(ctx); err != nil {
		return nil, err
	}
	release, err := postgres.HoldIdentityOperation(ctx, a.pool)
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
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		release, err := a.hold(ctx)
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
