//go:build linux

package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"time"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/agent"
	"switchyard/internal/domain"
)

type nodeLinuxReturnConfig struct {
	Authority blockAuthorityConfig     `json:"authority"`
	Scope     domain.NodeRecoveryScope `json:"scope"`
	Receiver  nodeReceiptEndpoint      `json:"receiver"`
	agent.RoutedExecutor
}

func runNodeRoutedPrepareReturn(args []string, out io.Writer) error {
	usage := errors.New("usage: switchyard node-routed-prepare-return --config FILE --permit FILE --sign-key FILE [--refresh]")
	flags := flag.NewFlagSet("node-routed-prepare-return", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile, permitFile, signKey singleArgument
	flags.Var(&configFile, "config", "")
	flags.Var(&permitFile, "permit", "")
	flags.Var(&signKey, "sign-key", "")
	refresh := flags.Bool("refresh", false, "observe the previously confirmed return")
	if flags.Parse(args) != nil || flags.NArg() != 0 || !configFile.set || !permitFile.set || !signKey.set {
		return usage
	}
	var config nodeLinuxReturnConfig
	var permit domain.RouteStagePermit
	if readAuthorizeInput(configFile.value, &config, 128<<10) != nil || readAuthorizeInput(permitFile.value, &permit, 128<<10) != nil ||
		!permit.Valid() || permit.Target.Stage != domain.PrepareReturn || permit.Target.Platform != "linux" ||
		permit.Target.Scope != config.Scope {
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
	if *refresh {
		return reportNodeRouteStageObservation(ctx, receiver, out,
			func(authorize func(context.Context, domain.SignedRouteStageReceipt) ([]byte, error)) (domain.SignedRouteStageObservation, error) {
				return config.RefreshLinuxRouteReturn(ctx, permit, key, authorize)
			})
	}
	return reportNodeRouteStageReceipt(ctx, receiver, permit, out,
		func(authorize func(context.Context) ([]byte, error)) (domain.SignedRouteStageReceipt, error) {
			return config.PrepareLinuxRouteReturn(ctx, permit, key, authorize)
		})
}
