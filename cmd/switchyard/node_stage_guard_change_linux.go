//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/agent"
	"switchyard/internal/domain"
)

func changeLinuxStageGuard(ctx context.Context, receiver v1.RoutedReceiptServiceClient, executor agent.RoutedExecutor,
	permit domain.RouteStagePermit, key ed25519.PrivateKey, action string,
) (string, error) {
	return executor.ChangeLinuxRouteGuard(ctx, permit, key, action, routeStageGuardAuthorizer(receiver, action))
}

func runNodeRoutedChangeGuard(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("node-routed-change-guard", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile, signKey, action singleArgument
	flags.Var(&configFile, "config", "")
	flags.Var(&signKey, "sign-key", "")
	flags.Var(&action, "action", "")
	if flags.Parse(args) != nil || flags.NArg() != 0 || !configFile.set || !signKey.set || !action.set || action.value != "protect" && action.value != "resume" {
		return errors.New("usage: switchyard node-routed-change-guard --config FILE --sign-key FILE --action protect|resume")
	}
	var config nodeLinuxReturnConfig
	if readAuthorizeInput(configFile.value, &config, 128<<10) != nil {
		return domain.ErrRouteStagePermit
	}
	ctx, cancel := context.WithTimeout(context.Background(), 24*time.Second)
	defer cancel()
	authority, _, closeAuthority, err := openActiveNodeAuthority(ctx, config.Authority)
	if err != nil {
		return err
	}
	defer closeAuthority()
	key, err := readRoutedSigningKey(ctx, authority, config.Scope, signKey.value)
	if err != nil {
		return err
	}
	defer clear(key)
	connection, err := openNodeReceiptConnection(config.Receiver)
	if err != nil {
		return err
	}
	defer connection.Close()
	receiver := v1.NewRoutedReceiptServiceClient(connection)
	current, err := discoverNodeRouteStage(ctx, receiver, config.Scope, "linux", domain.ActivateIngress)
	if err != nil {
		return err
	}
	if !current.Recorded {
		return domain.ErrRouteStagePermit
	}
	state, err := changeLinuxStageGuard(ctx, receiver, config.RoutedExecutor, current.Permit, key, action.value)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(nodeStageEvent{Stage: domain.ActivateIngress, OperationID: current.Permit.OperationID, State: state})
}
