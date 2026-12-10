package main

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"switchyard/internal/adapters/etcd"
	"switchyard/internal/observability"
)

// validateLeaderPreference rejects a malformed or duplicated preference list.
// The list names native etcd member names; it never encodes a site address.
func validateLeaderPreference(preferred []string) error {
	if len(preferred) > 16 {
		return errors.New("too many preferred etcd leader members")
	}
	seen := make(map[string]bool, len(preferred))
	for _, name := range preferred {
		if name == "" || len(name) > 128 {
			return errors.New("invalid preferred etcd leader member")
		}
		if seen[name] {
			return errors.New("duplicate preferred etcd leader member")
		}
		seen[name] = true
	}
	return nil
}

// leaderCheckInterval leaves a full election timeout of slack between checks
// so an intentional transfer settles before the next observation.
var leaderCheckInterval = 30 * time.Second

// startLeaderReconciler periodically reconciles leadership on both
// authoritative etcd clusters. A replica that cannot take the shared
// maintenance lease skips the cycle, so only one process moves leadership.
// Failures only log and count an alert event; the control plane keeps serving.
func startLeaderReconciler(ctx context.Context, timeouts etcd.Timeouts, intent, recovery etcd.ClusterMaintenance,
	preferred []string, acquire func(context.Context) (func(), bool, error)) *sync.WaitGroup {
	if len(preferred) == 0 || intent == nil || recovery == nil || acquire == nil {
		return &sync.WaitGroup{}
	}
	var workers sync.WaitGroup
	workers.Go(func() {
		timer := time.NewTimer(0)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
			}
			reconcileLeaderClusters(ctx, timeouts, intent, recovery, preferred, acquire)
			timer.Reset(leaderCheckInterval)
		}
	})
	return &workers
}

func reconcileLeaderClusters(ctx context.Context, timeouts etcd.Timeouts, intent, recovery etcd.ClusterMaintenance,
	preferred []string, acquire func(context.Context) (func(), bool, error)) {
	if ctx.Err() != nil {
		return
	}
	release, held, err := acquire(ctx)
	if err != nil {
		observability.Event("authority", "leader_lock_failed")
		slog.Warn("etcd leader reconciliation lease unavailable", "error", err)
		return
	}
	if !held {
		return
	}
	defer release()
	for _, cluster := range []struct {
		name string
		etcd.ClusterMaintenance
	}{{"intent", intent}, {"recovery", recovery}} {
		if ctx.Err() != nil {
			return
		}
		placement, err := etcd.ReconcileLeader(ctx, cluster.ClusterMaintenance, preferred, timeouts)
		switch {
		case err != nil:
			observability.Event("authority", "leader_migration_failed")
			slog.Warn("etcd leader reconciliation failed", "cluster", cluster.name,
				"leader", placement.LeaderName, "target", placement.TargetName, "error", err)
		case placement.Moved:
			observability.Event("authority", "leader_migrated")
			slog.Info("etcd leader moved to a preferred member", "cluster", cluster.name,
				"from", placement.LeaderName, "to", placement.TargetName)
		}
	}
}
