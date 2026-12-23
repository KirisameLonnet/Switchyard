//go:build linux || freebsd

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("revoked stdout") }

func captureStageLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var out bytes.Buffer
	log.SetOutput(&out)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return &out
}

func TestRouteStageUnavailableIsReportedOncePerState(t *testing.T) {
	for name, writer := range map[string]io.Writer{"working output": io.Discard, "broken output": brokenWriter{}} {
		t.Run(name, func(t *testing.T) {
			logged := captureStageLog(t)
			code, lookups := codes.PermissionDenied, 0
			client := nodeWaitClientStub{current: func(*v1.CurrentRouteStageRequest) (*v1.CurrentRouteStageResponse, error) {
				lookups++
				return nil, status.Error(code, "refused")
			}}
			config := nodeStageFollowConfig{platform: "opnsense", handlers: []nodeStageHandler{
				{stage: domain.ActivateIngress}, {stage: domain.ProtectIngress},
			}}
			last := make(map[domain.NativeStage]nodeStageEvent)
			encoder := json.NewEncoder(&nodeStageOutput{out: writer})
			var replay nodeStageFailureReplay
			pass := func(want int) {
				t.Helper()
				if err := followNodeRouteStagePass(t.Context(), client, config, nil, last, encoder, &replay); err != nil {
					t.Fatal(err)
				}
				if got := strings.Count(logged.String(), "route stage unavailable:"); got != want {
					t.Fatalf("got %d unavailable lines, want %d:\n%s", got, want, logged)
				}
			}
			for range 3 {
				pass(2) // one per stage, however often it is polled
			}
			if lookups != 6 {
				t.Fatalf("a later stage was skipped: %d lookups", lookups)
			}
			code = codes.NotFound
			pass(2)
			code = codes.PermissionDenied
			pass(4) // a returning failure is reported again
			for stage, event := range last {
				event.reported = event.reported.Add(-routeStageReminderInterval)
				last[stage] = event
			}
			pass(6)
			pass(6)
		})
	}
}

func TestDeniedRouteStageBacksOffButResumesOnAuthorization(t *testing.T) {
	const poll = 20 * time.Millisecond
	denied := map[domain.NativeStage]nodeStageEvent{
		domain.ActivateIngress: {State: "unavailable", denied: true},
		domain.ProtectIngress:  {State: "unavailable", denied: true},
	}
	code, calls := codes.PermissionDenied, 0
	restoreAfter := -1
	client := nodeWaitClientStub{wait: func(context.Context, *v1.WaitRouteStagePermitRequest) (*v1.WaitRouteStagePermitResponse, error) {
		calls++
		if calls == restoreAfter {
			code = codes.OK
		}
		if code != codes.OK {
			return nil, status.Error(code, "refused")
		}
		return &v1.WaitRouteStagePermitResponse{Changed: true}, nil
	}}
	var previous codes.Code
	var delay time.Duration
	wait := func() time.Duration {
		start := time.Now()
		waitNodeRouteStage(t.Context(), client, domain.NodeRecoveryScope{}, denied, &previous, &delay, poll)
		return time.Since(start)
	}
	for _, want := range []time.Duration{poll, 2 * poll, 4 * poll} {
		calls = 0
		if elapsed := wait(); elapsed < want || delay != want {
			t.Fatalf("backoff %s after %s, want %s", delay, elapsed, want)
		}
		if calls < int(want/poll)/2 {
			t.Fatalf("wake stopped being polled during backoff: %d calls", calls)
		}
	}
	delay = maxRouteStageDeniedRetry
	calls, restoreAfter = 0, 3
	if elapsed := wait(); elapsed > 20*poll || calls != 3 {
		t.Fatalf("restored authorization waited %s over %d calls", elapsed, calls)
	}
	if delay != maxRouteStageDeniedRetry {
		t.Fatalf("backoff exceeded its limit: %s", delay)
	}
	denied[domain.ActivateIngress] = nodeStageEvent{State: "awaiting-permit"}
	wait()
	if delay != 0 {
		t.Fatalf("backoff was not reset: %s", delay)
	}
}
