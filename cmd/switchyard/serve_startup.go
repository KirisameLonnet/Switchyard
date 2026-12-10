package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"
)

const (
	// serveDependencyRetryInterval is short enough that a dependency which
	// becomes ready right after boot is used promptly.
	serveDependencyRetryInterval = 2 * time.Second
	// serveDependencyRetryWindow bounds the wait before the process exits.
	// systemd Restart=always and procd respawn start it again, so a
	// dependency that stays unavailable is retried across process starts.
	serveDependencyRetryWindow = 5 * time.Minute
	// serveDependencyAttemptTimeout bounds one probe of a dependency so a
	// hung connect cannot consume the whole retry window.
	serveDependencyAttemptTimeout = 10 * time.Second
)

// retryServeDependency calls attempt until it succeeds, the retry window
// expires, or ctx is canceled. Every attempt receives its own timeout.
func retryServeDependency(ctx context.Context, name string, window, interval, attemptTimeout time.Duration,
	attempt func(context.Context) error,
) error {
	if ctx == nil || attempt == nil || window <= 0 || interval <= 0 || attemptTimeout <= 0 {
		return errors.New("invalid serve dependency retry configuration")
	}
	deadline := time.Now().Add(window)
	var last error
	for {
		attemptCtx, cancel := context.WithTimeout(ctx, attemptTimeout)
		last = attempt(attemptCtx)
		cancel()
		if last == nil {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return errors.Join(last, err)
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return fmt.Errorf("serve dependency %s did not become ready within %s: %w", name, window, last)
		}
		wait := min(interval, remaining)
		log.Printf("serve dependency %s is not ready: %v; retrying in %s", name, last, wait)
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return errors.Join(last, ctx.Err())
		case <-timer.C:
		}
	}
}
