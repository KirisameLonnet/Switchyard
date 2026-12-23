//go:build linux || freebsd

package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

type nodeWaitClientStub struct {
	v1.RoutedReceiptServiceClient
	wait    func(context.Context, *v1.WaitRouteStagePermitRequest) (*v1.WaitRouteStagePermitResponse, error)
	current func(*v1.CurrentRouteStageRequest) (*v1.CurrentRouteStageResponse, error)
}

func (s nodeWaitClientStub) WaitRouteStagePermit(ctx context.Context, request *v1.WaitRouteStagePermitRequest, _ ...grpc.CallOption) (*v1.WaitRouteStagePermitResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.wait(ctx, request)
}

func (s nodeWaitClientStub) CurrentRouteStage(_ context.Context, request *v1.CurrentRouteStageRequest, _ ...grpc.CallOption) (*v1.CurrentRouteStageResponse, error) {
	return s.current(request)
}

func TestNodeWakeLogsAndUsesPollAfterDisconnectOrOldController(t *testing.T) {
	var log bytes.Buffer
	logging := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	t.Cleanup(func() { slog.SetDefault(logging) })
	for _, code := range []codes.Code{codes.Unavailable, codes.Unimplemented} {
		t.Run(code.String(), func(t *testing.T) {
			log.Reset()
			const poll = 8 * time.Millisecond
			var previous codes.Code
			client := nodeWaitClientStub{wait: func(context.Context, *v1.WaitRouteStagePermitRequest) (*v1.WaitRouteStagePermitResponse, error) {
				return nil, status.Error(code, "private transport message")
			}}
			for range 2 {
				start := time.Now()
				waitNodeRouteStage(t.Context(), client, domain.NodeRecoveryScope{}, nil, &previous, new(time.Duration), poll)
				if previous != code || time.Since(start) < poll {
					t.Fatalf("wait did not fall back to the polling interval: %v", previous)
				}
			}
			if strings.Count(log.String(), "falling back to polling") != 1 || !strings.Contains(log.String(), "grpc_code="+code.String()) ||
				strings.Contains(log.String(), "private transport message") {
				t.Fatalf("expected one explicit fallback reason with no private data: %s", log.String())
			}
		})
	}
}

func TestNodeWakeCarriesSeenOperationsAndReturnsImmediately(t *testing.T) {
	var previous codes.Code
	client := nodeWaitClientStub{wait: func(_ context.Context, request *v1.WaitRouteStagePermitRequest) (*v1.WaitRouteStagePermitResponse, error) {
		if request.GetNodeId() != "pf" || request.GetSeenProtectOperationId() != "p" || request.GetSeenActivateOperationId() != "a" {
			t.Fatal("wake poll lost authenticated scope or observed operations")
		}
		return &v1.WaitRouteStagePermitResponse{Changed: true}, nil
	}}
	start := time.Now()
	waitNodeRouteStage(t.Context(), client, domain.NodeRecoveryScope{NodeID: "pf"}, map[domain.NativeStage]nodeStageEvent{
		domain.ProtectIngress: {OperationID: "p"}, domain.ActivateIngress: {OperationID: "a"},
	}, &previous, new(time.Duration), 5*time.Second)
	if time.Since(start) >= time.Second {
		t.Fatal("notification did not wake the executor ahead of the poll")
	}
}

func TestNodeWakeProtectPutAfterFailedActivationDiscovery(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	waiting := make(chan struct{}, 1)
	protectPut := make(chan struct{})
	nextProtect := make(chan time.Time, 1)
	done := make(chan error, 1)
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	protectLookups := 0
	client := nodeWaitClientStub{
		current: func(request *v1.CurrentRouteStageRequest) (*v1.CurrentRouteStageResponse, error) {
			if request.GetStage() == string(domain.ActivateIngress) {
				return nil, status.Error(codes.FailedPrecondition, "activation discovery failed")
			}
			protectLookups++
			if protectLookups == 2 {
				nextProtect <- time.Now()
				cancel()
			}
			return nil, status.Error(codes.NotFound, "protect permit")
		},
		wait: func(ctx context.Context, _ *v1.WaitRouteStagePermitRequest) (*v1.WaitRouteStagePermitResponse, error) {
			waiting <- struct{}{}
			select {
			case <-protectPut:
				return &v1.WaitRouteStagePermitResponse{Changed: true}, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		},
	}
	go func() {
		done <- followNodeRouteStages(ctx, client, nodeStageFollowConfig{
			platform: "opnsense",
			handlers: []nodeStageHandler{{stage: domain.ActivateIngress}, {stage: domain.ProtectIngress}},
		}, nil, io.Discard)
	}()

	select {
	case <-waiting:
	case <-ctx.Done():
		t.Fatal("failed activation discovery bypassed the wait")
	}
	putAt := time.Now()
	close(protectPut)
	select {
	case started := <-nextProtect:
		elapsed := started.Sub(putAt)
		if elapsed > 1500*time.Millisecond {
			t.Fatalf("Protect lookup started %s after the PUT", elapsed)
		}
		t.Logf("Protect lookup started %s after the PUT", elapsed)
	case <-ctx.Done():
		t.Fatal("Protect PUT did not wake the next pass")
	}
}

func TestNodeWakeLimitsPassRateWhenDiscoveryKeepsFailing(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	var starts []time.Time
	waitCalls := 0
	client := nodeWaitClientStub{
		current: func(*v1.CurrentRouteStageRequest) (*v1.CurrentRouteStageResponse, error) {
			starts = append(starts, time.Now())
			if len(starts) == 3 {
				cancel()
			}
			return nil, status.Error(codes.FailedPrecondition, "activation discovery failed")
		},
		wait: func(context.Context, *v1.WaitRouteStagePermitRequest) (*v1.WaitRouteStagePermitResponse, error) {
			waitCalls++
			return &v1.WaitRouteStagePermitResponse{Changed: true}, nil
		},
	}
	err := followNodeRouteStages(ctx, client, nodeStageFollowConfig{
		platform: "opnsense",
		handlers: []nodeStageHandler{{stage: domain.ActivateIngress}},
	}, nil, io.Discard)
	if err != nil || len(starts) != 3 || waitCalls != 2 {
		t.Fatalf("got %d passes, %d waits and error %v", len(starts), waitCalls, err)
	}
	for i := 1; i < len(starts); i++ {
		elapsed := starts[i].Sub(starts[i-1])
		if elapsed < time.Second {
			t.Fatalf("failed discovery triggered another pass after %s", elapsed)
		}
		t.Logf("interval between failed discovery passes: %s", elapsed)
	}
}
