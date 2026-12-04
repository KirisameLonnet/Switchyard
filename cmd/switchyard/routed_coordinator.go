package main

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"time"

	"switchyard/internal/adapters/etcd"
	"switchyard/internal/domain"
	"switchyard/internal/observability"

	"go.opentelemetry.io/otel/trace"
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

func validateBindingCoordinator(scopes []etcd.RoutedResourceScope) error {
	if err := validateRoutedCoordinator(scopes); err != nil {
		return err
	}
	for _, scope := range scopes {
		if !domain.IsRoleBindingResourceID(scope.ResourceID) {
			return errors.New("binding coordinator requires role binding resources")
		}
	}
	return nil
}

func startRoutedCoordinator(ctx context.Context, store *etcd.Store, scopes []etcd.RoutedResourceScope, discoverMesh bool) *sync.WaitGroup {
	var workers sync.WaitGroup
	for _, scope := range scopes {
		workers.Go(func() { coordinateRoutedResource(ctx, store, scope) })
	}
	if discoverMesh {
		workers.Go(func() { coordinatePublishedMesh(ctx, store, scopes) })
	}
	return &workers
}

func coordinatePublishedMesh(ctx context.Context, store *etcd.Store, configured []etcd.RoutedResourceScope) {
	for ctx.Err() == nil {
		delay := 10 * time.Second
		read, stop := context.WithTimeout(ctx, 10*time.Second)
		scopes, err := store.ListMeshRoutedResources(read)
		stop()
		if err != nil {
			observability.Event("coordinator", "retry")
		}
		var pending []etcd.RoutedScheduleObservation
		for _, scope := range scopes {
			if ctx.Err() != nil || slices.Contains(configured, scope) {
				continue
			}
			iteration, cancel := context.WithTimeout(ctx, 10*time.Second)
			observation, err := store.ReconcileRoutedResource(iteration, scope)
			cancel()
			if observation.Unfinished > 0 {
				delay = 2 * time.Second
				pending = append(pending, observation)
			}
			if err != nil || observation.Blocked > 0 {
				observability.Event("coordinator", "blocked")
			}
		}
		wake, stop := context.WithTimeout(ctx, delay)
		watchErr := store.WaitRoutedStageProgress(wake, nil, pending...)
		if watchErr != nil {
			// A disrupted watch falls back to the same timer, including
			// time already spent waiting for a stage event.
			<-wake.Done()
		}
		stop()
	}
}

func coordinateRoutedResource(ctx context.Context, store *etcd.Store, scope etcd.RoutedResourceScope) {
	coordinateResource(ctx, store, scope, "routed", store.ReconcileRoutedResource)
}

func startBindingCoordinator(ctx context.Context, store *etcd.Store, scopes []etcd.RoutedResourceScope) *sync.WaitGroup {
	var workers sync.WaitGroup
	for _, scope := range scopes {
		workers.Go(func() { coordinateResource(ctx, store, scope, "binding", store.ReconcileRoleBindingResource) })
	}
	return &workers
}

func coordinateResource(ctx context.Context, store *etcd.Store, scope etcd.RoutedResourceScope, kind string, reconcile func(context.Context, etcd.RoutedResourceScope) (etcd.RoutedScheduleObservation, error)) {
	var blocked bool
	for ctx.Err() == nil {
		read, cancel := context.WithTimeout(ctx, 10*time.Second)
		iteration, done := observability.Begin(read, "coordinator", kind, trace.SpanKindInternal)
		observation, err := reconcile(iteration, scope)
		done(err)
		cancel()
		if observation.Blocked != 0 {
			observability.Event("coordinator", "blocked")
		}
		if observation.Unfinished != 0 {
			observability.Event("coordinator", "pending")
		}
		if waiting := err != nil || observation.Blocked != 0; waiting != blocked && ctx.Err() == nil {
			blocked = waiting
			if blocked {
				slog.Warn(kind+" coordination blocked", "tenant", scope.TenantID, "resource", scope.ResourceID)
			} else {
				slog.Info(kind+" coordination resumed", "tenant", scope.TenantID, "resource", scope.ResourceID)
			}
		}
		if err != nil || observation.StoreRevision <= 0 {
			observability.Event("coordinator", "retry")
			waitRoutedRetry(ctx, time.Second)
			continue
		}
		delay := 20 * time.Second
		if observation.Unfinished != 0 {
			delay = 2 * time.Second
		}
		wake, stop := context.WithTimeout(ctx, delay)
		if kind == "routed" {
			err = store.WaitRoutedStageProgress(wake, &scope, observation)
		} else {
			err = store.WaitRoutedResource(wake, scope, observation.StoreRevision)
		}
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
