//go:build linux || freebsd

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"log/slog"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/agent"
	"switchyard/internal/domain"
)

type nodeStageFailureReplay struct {
	retryAt time.Time
	delay   time.Duration
}

type reportNodeStageFailure func(context.Context, domain.SignedRouteStageReceipt, []byte) error

func (s *nodeStageFailureReplay) retry() {
	s.delay = min(max(time.Second, 2*s.delay), routeStagePollInterval)
	s.retryAt = time.Now().Add(s.delay)
}

func (s *nodeStageFailureReplay) wait(ctx context.Context) bool {
	if s.retryAt.IsZero() {
		return false
	}
	waitRoutedRetry(ctx, time.Until(s.retryAt))
	return true
}

func (s *nodeStageFailureReplay) reporter(receiver v1.RoutedReceiptServiceClient, directory string, key ed25519.PrivateKey) reportNodeStageFailure {
	if directory == "" {
		return nil
	}
	return func(ctx context.Context, proof domain.SignedRouteStageReceipt, raw []byte) error {
		return s.send(ctx, receiver, directory, key, proof, raw, false)
	}
}

func (s *nodeStageFailureReplay) drain(ctx context.Context, receiver v1.RoutedReceiptServiceClient, directory string,
	scope domain.NodeRecoveryScope, key ed25519.PrivateKey,
) bool {
	if directory == "" {
		return false
	}
	if time.Now().Before(s.retryAt) {
		return true
	}
	proof, found, err := agent.PendingPFActivationFailure(directory, scope, key)
	if err != nil {
		s.retry()
		slog.WarnContext(ctx, "PF activation failure journal unavailable", "error", err)
		return true
	}
	if !found {
		*s = nodeStageFailureReplay{}
		return false
	}
	raw, err := json.Marshal(proof)
	if err != nil {
		s.retry()
		return true
	}
	return s.send(ctx, receiver, directory, key, proof, raw, true) != nil
}

func (s *nodeStageFailureReplay) send(ctx context.Context, receiver v1.RoutedReceiptServiceClient, directory string,
	key ed25519.PrivateKey, proof domain.SignedRouteStageReceipt, raw []byte, replayed bool,
) error {
	call, cancel := context.WithTimeout(context.WithoutCancel(ctx), routeStageFailureReportTimeout)
	_, err := receiver.RecordRouteStageReceipt(call, &v1.RecordRouteStageReceiptRequest{SignedReceipt: raw})
	cancel()
	operation := proof.Receipt.Permit.OperationID
	superseded := pfActivationFailureSuperseded(err)
	if err != nil && !superseded {
		s.retry()
		slog.InfoContext(ctx, "PF activation failure delivery pending", "operation", operation, "grpc_code", status.Code(err).String())
		return err
	}
	if err := agent.ClearPendingPFActivationFailure(directory, proof, key); err != nil {
		s.retry()
		return err
	}
	*s = nodeStageFailureReplay{}
	if superseded {
		slog.InfoContext(ctx, "PF activation failure superseded", "operation", operation)
	} else {
		slog.InfoContext(ctx, "PF activation failure delivered", "operation", operation, "replayed", replayed)
	}
	return nil
}

func pfActivationFailureSuperseded(err error) bool {
	if status.Code(err) != codes.Aborted {
		return false
	}
	for _, detail := range status.Convert(err).Details() {
		if info, ok := detail.(*errdetails.ErrorInfo); ok &&
			info.GetDomain() == "switchyard" && info.GetReason() == domain.PFActivationFailureSupersededReason {
			return true
		}
	}
	return false
}
