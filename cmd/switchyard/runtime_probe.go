package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"switchyard/internal/observability"
)

type runtimeProbe struct {
	server *http.Server
	errors <-chan error
	ready  atomic.Bool
}

func startRuntimeProbe(ctx context.Context, address string, check func(context.Context) error) (*runtimeProbe, error) {
	if address == "" {
		return &runtimeProbe{}, nil
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return nil, errors.New("cannot bind operations listener")
	}
	failures := make(chan error, 1)
	mux := http.NewServeMux()
	p := &runtimeProbe{server: &http.Server{
		Handler: mux, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 3 * time.Second,
		WriteTimeout: 3 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 4096,
	}, errors: failures}
	mux.HandleFunc("GET /livez", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if !p.ready.Load() || ctx.Err() != nil {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.Handle("GET /metrics", observability.Metrics())
	go func() { failures <- p.server.Serve(listener) }()
	go p.checkReadiness(ctx, check)
	return p, nil
}

func (p *runtimeProbe) checkReadiness(ctx context.Context, check func(context.Context) error) {
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for ctx.Err() == nil {
		probe, cancel := context.WithTimeout(ctx, 2*time.Second)
		err := check(probe)
		cancel()
		p.ready.Store(err == nil)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (p *runtimeProbe) close() {
	if p.server != nil {
		_ = p.server.Close()
	}
}
