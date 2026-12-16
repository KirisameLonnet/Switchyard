package main

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"switchyard/internal/adapters/postgres"
	"switchyard/internal/service/accountreplication"
)

// startAccountReplicationMonitor watches the local logical replication
// subscription. It does not read the peer site: the verdict comes from the
// local PostgreSQL catalogs only. A nil configuration starts nothing.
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
		monitors = append(monitors, monitor)
	}
	for _, monitor := range monitors {
		workers.Go(func() { monitor.Run(ctx) })
	}
	return workers, nil
}
