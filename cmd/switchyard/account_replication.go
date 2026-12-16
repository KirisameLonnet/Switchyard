package main

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"switchyard/internal/adapters/postgres"
	"switchyard/internal/service/accountreplication"
)

// startAccountReplicationMonitor watches the local logical replication
// subscription. The verdict comes from the local PostgreSQL catalogs, plus a
// read-only row comparison with the peer for subscriptions that configure one. A nil configuration starts nothing.
func startAccountReplicationMonitor(ctx context.Context, pool *pgxpool.Pool, c *serveAccountReplication) (*sync.WaitGroup, error) {
	workers := &sync.WaitGroup{}
	if c == nil {
		return workers, nil
	}
	interval := 15 * time.Second
	if c.Interval != "" {
		parsed, err := time.ParseDuration(c.Interval)
		if err != nil {
			return nil, errors.New("account replication interval is invalid")
		}
		interval = parsed
	}
	if len(c.Subscriptions) == 0 || len(c.Subscriptions) > 8 {
		return nil, errors.New("account replication needs between one and eight subscription names")
	}
	for name := range c.Peers {
		if !slices.Contains(c.Subscriptions, name) {
			return nil, errors.New("account replication peer names an unknown subscription")
		}
	}
	seen := make(map[string]bool, len(c.Subscriptions))
	var monitors []*accountreplication.Monitor
	for _, name := range c.Subscriptions {
		source, err := postgres.NewReplicationStatus(pool, name)
		if err != nil || seen[name] {
			return nil, errors.New("account replication subscription name is invalid")
		}
		seen[name] = true
		monitor := accountreplication.NewMonitor(name, source, interval)
		if monitor == nil {
			return nil, errors.New("account replication interval must be between 1s and 10m")
		}
		if peer, ok := c.Peers[name]; ok {
			comparer, err := newReplicationComparer(ctx, workers, pool, name, peer)
			if err != nil {
				return nil, err
			}
			monitor.WithComparer(comparer)
		}
		monitors = append(monitors, monitor)
	}
	for _, monitor := range monitors {
		workers.Go(func() { monitor.Run(ctx) })
	}
	return workers, nil
}

// newReplicationComparer opens the read-only pools for one row comparison.
// Pools connect lazily, so an unreachable peer at startup is reported by the
// monitor as Interrupted instead of failing serve. Both pools are closed when
// ctx ends.
func newReplicationComparer(ctx context.Context, workers *sync.WaitGroup, serve *pgxpool.Pool, name string, p serveReplicationPeer) (*postgres.ReplicationCompare, error) {
	if p.PeerDSN == "" {
		return nil, errors.New("account replication peerDsn is required")
	}
	open := func(dsn string) (*pgxpool.Pool, error) {
		cfg, err := pgxpool.ParseConfig(dsn)
		if err != nil {
			return nil, errors.New("account replication DSN is invalid")
		}
		cfg.MaxConns = 1
		cfg.ConnConfig.ConnectTimeout = 5 * time.Second
		cfg.ConnConfig.RuntimeParams["default_transaction_read_only"] = "on"
		return pgxpool.NewWithConfig(ctx, cfg)
	}
	peer, err := open(p.PeerDSN)
	if err != nil {
		return nil, err
	}
	local := serve
	closeLocal := func() {}
	if p.LocalDSN != "" {
		if local, err = open(p.LocalDSN); err != nil {
			peer.Close()
			return nil, err
		}
		closeLocal = local.Close
	}
	comparer, err := postgres.NewReplicationCompare(local, peer, name)
	if err != nil {
		peer.Close()
		closeLocal()
		return nil, err
	}
	workers.Go(func() {
		<-ctx.Done()
		peer.Close()
		closeLocal()
	})
	return comparer, nil
}
