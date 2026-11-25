package main

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"switchyard/internal/adapters/etcd"
)

func validateRoutedCoordinator(scopes []etcd.RoutedResourceScope) error {
	if len(scopes) > 32 {
		return errors.New("too many routed coordinator resources")
	}
	seen := make(map[etcd.RoutedResourceScope]bool, len(scopes))
	for _, scope := range scopes {
		if !scope.Valid() || seen[scope] {
			return errors.New("invalid or duplicate routed coordinator resource")
		}
		seen[scope] = true
	}
	return nil
}

func startRoutedCoordinator(ctx context.Context, store *etcd.Store, scopes []etcd.RoutedResourceScope) *sync.WaitGroup {
	var workers sync.WaitGroup
	for _, scope := range scopes {
		workers.Go(func() { coordinateRoutedResource(ctx, store, scope) })
	}
	return &workers
}

func coordinateRoutedResource(ctx context.Context, store *etcd.Store, scope etcd.RoutedResourceScope) {
	var blocked bool
	for ctx.Err() == nil {
		read, cancel := context.WithTimeout(ctx, 10*time.Second)
		observation, err := store.ReconcileRoutedResource(read, scope)
		cancel()
		if waiting := err != nil || observation.Blocked != 0; waiting != blocked && ctx.Err() == nil {
			blocked = waiting
			if blocked {
				slog.Warn("routed coordination blocked", "tenant", scope.TenantID, "resource", scope.ResourceID)
			} else {
				slog.Info("routed coordination resumed", "tenant", scope.TenantID, "resource", scope.ResourceID)
			}
		}
		if err != nil || observation.StoreRevision <= 0 {
			waitRoutedRetry(ctx, time.Second)
			continue
		}
		delay := 20 * time.Second
		if observation.Unfinished != 0 {
			delay = 2 * time.Second
		}
		wake, stop := context.WithTimeout(ctx, delay)
		err = store.WaitRoutedResource(wake, scope, observation.StoreRevision)
		interrupted := err != nil && wake.Err() == nil
		stop()
		if interrupted {
			waitRoutedRetry(ctx, 250*time.Millisecond)
		}
	}
}

func waitRoutedRetry(ctx context.Context, delay time.Duration) {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}
