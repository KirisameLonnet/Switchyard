//go:build linux || freebsd

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

type nodeStageHandler struct {
	stage   domain.NativeStage
	prepare func(context.Context, domain.RouteStagePermit, ed25519.PrivateKey, func(context.Context) ([]byte, error)) (domain.SignedRouteStageReceipt, error)
	observe func(context.Context, domain.RouteStagePermit, ed25519.PrivateKey, func(context.Context, domain.SignedRouteStageReceipt) ([]byte, error)) (domain.SignedRouteStageObservation, error)
}

type nodeStageEvent struct {
	Stage       domain.NativeStage `json:"stage"`
	OperationID string             `json:"operationId,omitempty"`
	State       string             `json:"state"`
}

type nodeStageFollowConfig struct {
	authority blockAuthorityConfig
	scope     domain.NodeRecoveryScope
	receiver  nodeReceiptEndpoint
	platform  string
	handlers  []nodeStageHandler
}

func runNodeStageFollow(command string, args []string, out io.Writer,
	load func(string) (nodeStageFollowConfig, error),
) error {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile, signKey singleArgument
	flags.Var(&configFile, "config", "")
	flags.Var(&signKey, "sign-key", "")
	if flags.Parse(args) != nil || flags.NArg() != 0 || !configFile.set || !signKey.set {
		return errors.New("usage: switchyard " + command + " --config FILE --sign-key FILE")
	}
	config, err := load(configFile.value)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	boot, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	authority, _, closeAuthority, err := openActiveNodeAuthority(boot, config.authority)
	if err != nil {
		return err
	}
	defer closeAuthority()
	key, err := readRoutedSigningKey(boot, authority, config.scope, signKey.value)
	if err != nil {
		return err
	}
	defer clear(key)
	connection, err := openNodeReceiptConnection(config.receiver)
	if err != nil {
		return err
	}
	defer connection.Close()
	cancel()
	return followNodeRouteStages(ctx, v1.NewRoutedReceiptServiceClient(connection), config.scope, config.platform, config.handlers, key, out)
}

func followNodeRouteStages(ctx context.Context, receiver v1.RoutedReceiptServiceClient, scope domain.NodeRecoveryScope,
	platform string, stages []nodeStageHandler, key ed25519.PrivateKey, out io.Writer,
) error {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	encoder := json.NewEncoder(out)
	last := make(map[domain.NativeStage]nodeStageEvent, len(stages))
	for ctx.Err() == nil {
		for _, handler := range stages {
			phase, cancel := context.WithTimeout(ctx, 7*time.Second)
			event := followNodeRouteStage(phase, receiver, scope, platform, handler, key)
			cancel()
			if ctx.Err() != nil {
				return nil
			}
			if event != last[handler.stage] {
				if err := encoder.Encode(event); err != nil {
					return err
				}
				last[handler.stage] = event
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
	return nil
}

func followNodeRouteStage(ctx context.Context, receiver v1.RoutedReceiptServiceClient, scope domain.NodeRecoveryScope,
	platform string, handler nodeStageHandler, key ed25519.PrivateKey,
) nodeStageEvent {
	event := nodeStageEvent{Stage: handler.stage, State: "unavailable"}
	current, err := discoverNodeRouteStage(ctx, receiver, scope, platform, handler.stage)
	if err != nil {
		if status.Code(err) == codes.NotFound {
			event.State = "awaiting-permit"
		}
		return event
	}
	permit := current.Permit
	event.OperationID = permit.OperationID
	if current.Recorded {
		err = reportNodeRouteStageObservation(ctx, receiver, io.Discard,
			func(authorize func(context.Context, domain.SignedRouteStageReceipt) ([]byte, error)) (domain.SignedRouteStageObservation, error) {
				return handler.observe(ctx, permit, key, authorize)
			})
		if err == nil {
			event.State = "observed"
		}
	} else {
		err = reportNodeRouteStageReceipt(ctx, receiver, permit, io.Discard,
			func(authorize func(context.Context) ([]byte, error)) (domain.SignedRouteStageReceipt, error) {
				return handler.prepare(ctx, permit, key, authorize)
			})
		if err == nil {
			event.State = "confirmed"
		}
	}
	return event
}
