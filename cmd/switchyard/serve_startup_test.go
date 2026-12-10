package main

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRetryServeDependencyWaitsForLateDependency(t *testing.T) {
	var attempts atomic.Int32
	err := retryServeDependency(context.Background(), "etcd", time.Second, time.Millisecond, time.Second, func(context.Context) error {
		if attempts.Add(1) < 3 {
			return errors.New("connection refused")
		}
		return nil
	})
	if err != nil || attempts.Load() != 3 {
		t.Fatalf("retry: %v after %d attempts", err, attempts.Load())
	}
}

func TestRetryServeDependencyExpiresWithLastError(t *testing.T) {
	err := retryServeDependency(context.Background(), "postgres", 30*time.Millisecond, 5*time.Millisecond, time.Second,
		func(context.Context) error { return errors.New("database is starting") })
	if err == nil || !strings.Contains(err.Error(), "postgres") || !strings.Contains(err.Error(), "database is starting") {
		t.Fatalf("retry did not report the dependency and its last error: %v", err)
	}
}

func TestRetryServeDependencyStopsOnCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var attempts atomic.Int32
	started := time.Now()
	err := retryServeDependency(ctx, "kratos", time.Minute, time.Hour, time.Second, func(context.Context) error {
		attempts.Add(1)
		cancel()
		return errors.New("unavailable")
	})
	if !errors.Is(err, context.Canceled) || attempts.Load() != 1 || time.Since(started) > 5*time.Second {
		t.Fatalf("retry ignored cancellation: %v after %d attempts", err, attempts.Load())
	}
}

func TestRetryServeDependencyRejectsInvalidConfiguration(t *testing.T) {
	attempt := func(context.Context) error { return nil }
	for _, call := range []func() error{
		func() error {
			return retryServeDependency(nil, "etcd", time.Second, time.Second, time.Second, attempt)
		},
		func() error {
			return retryServeDependency(context.Background(), "etcd", 0, time.Second, time.Second, attempt)
		},
		func() error {
			return retryServeDependency(context.Background(), "etcd", time.Second, 0, time.Second, attempt)
		},
		func() error {
			return retryServeDependency(context.Background(), "etcd", time.Second, time.Second, 0, attempt)
		},
		func() error {
			return retryServeDependency(context.Background(), "etcd", time.Second, time.Second, time.Second, nil)
		},
	} {
		if err := call(); err == nil {
			t.Fatal("accepted invalid retry configuration")
		}
	}
}
