package main

import (
	"errors"
	"net/http"

	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
	"switchyard/internal/observability"
)

func observeControlHTTP(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := observability.TraceContext.Extract(r.Context(), propagation.HeaderCarrier(r.Header))
		ctx, done := observability.Begin(ctx, "api", "http", trace.SpanKindServer)
		status := &observedResponse{ResponseWriter: w}
		next.ServeHTTP(status, r.WithContext(ctx))
		var err error
		if status.code >= 400 {
			err = errors.New("HTTP request failed")
		}
		done(err)
	})
}

type observedResponse struct {
	http.ResponseWriter
	code int
}

func (r *observedResponse) WriteHeader(code int) {
	if r.code == 0 && code >= 200 {
		r.code = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *observedResponse) Write(p []byte) (int, error) {
	if r.code == 0 {
		r.code = http.StatusOK
	}
	return r.ResponseWriter.Write(p)
}

func (r *observedResponse) Unwrap() http.ResponseWriter { return r.ResponseWriter }
