//go:build linux || freebsd

package main

import (
	"bytes"
	"context"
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
	wait func(*v1.WaitRouteStagePermitRequest) (*v1.WaitRouteStagePermitResponse, error)
}

func (s nodeWaitClientStub) WaitRouteStagePermit(_ context.Context, request *v1.WaitRouteStagePermitRequest, _ ...grpc.CallOption) (*v1.WaitRouteStagePermitResponse, error) {
	return s.wait(request)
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
			client := nodeWaitClientStub{wait: func(*v1.WaitRouteStagePermitRequest) (*v1.WaitRouteStagePermitResponse, error) {
				return nil, status.Error(code, "private transport message")
			}}
			for range 2 {
				start := time.Now()
				waitNodeRouteStage(t.Context(), client, domain.NodeRecoveryScope{}, nil, &previous, poll)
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
	client := nodeWaitClientStub{wait: func(request *v1.WaitRouteStagePermitRequest) (*v1.WaitRouteStagePermitResponse, error) {
		if request.GetNodeId() != "pf" || request.GetSeenProtectOperationId() != "p" || request.GetSeenActivateOperationId() != "a" {
			t.Fatal("wake poll lost authenticated scope or observed operations")
		}
		return &v1.WaitRouteStagePermitResponse{Changed: true}, nil
	}}
	start := time.Now()
	waitNodeRouteStage(t.Context(), client, domain.NodeRecoveryScope{NodeID: "pf"}, map[domain.NativeStage]nodeStageEvent{
		domain.ProtectIngress: {OperationID: "p"}, domain.ActivateIngress: {OperationID: "a"},
	}, &previous, 5*time.Second)
	if time.Since(start) >= time.Second {
		t.Fatal("notification did not wake the executor ahead of the poll")
	}
}
