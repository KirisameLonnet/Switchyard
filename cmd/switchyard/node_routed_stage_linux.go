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

func runNodeRoutedFollowStages(args []string, out io.Writer) error {
	return runNodeStageFollow("node-routed-follow-stages", args, out, func(path string) (nodeStageFollowConfig, error) {
		var config nodeLinuxReturnConfig
		if readAuthorizeInput(path, &config, 128<<10) != nil {
			return nodeStageFollowConfig{}, domain.ErrRouteStagePermit
		}
		handlers := []nodeStageHandler{
			{domain.PrepareEgress, config.PrepareLinuxRouteEgress, config.RefreshLinuxRouteEgress},
			{domain.PrepareReturn, config.PrepareLinuxRouteReturn, config.RefreshLinuxRouteReturn},
			{domain.ProtectIngress, config.ProtectLinuxRouteIngress, config.RefreshLinuxRouteProtection},
		}
		return nodeStageFollowConfig{config.Authority, config.Scope, config.Receiver, "linux", handlers}, nil
	})
}

func runNodeRoutedPrepareStage(command string, args []string, out io.Writer) error {
	usage := errors.New("usage: switchyard " + command + " --config FILE --sign-key FILE [--permit FILE] [--refresh]")
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile, permitFile, signKey singleArgument
	flags.Var(&configFile, "config", "")
	flags.Var(&permitFile, "permit", "")
	flags.Var(&signKey, "sign-key", "")
	refresh := flags.Bool("refresh", false, "observe the previously confirmed stage")
	if flags.Parse(args) != nil || flags.NArg() != 0 || !configFile.set || !signKey.set {
		return usage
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
	stage := domain.PrepareReturn
	prepare, observe := config.PrepareLinuxRouteReturn, config.RefreshLinuxRouteReturn
	switch command {
	case "node-routed-prepare-egress":
		stage = domain.PrepareEgress
		prepare, observe = config.PrepareLinuxRouteEgress, config.RefreshLinuxRouteEgress
	case "node-routed-protect-ingress":
		stage = domain.ProtectIngress
		prepare, observe = config.ProtectLinuxRouteIngress, config.RefreshLinuxRouteProtection
	case "node-routed-activate-ingress":
		stage = domain.ActivateIngress
		prepare, observe = config.ActivateLinuxRouteIngress, config.RefreshLinuxRouteActivation
	}
	permit, err := readNodeRouteStagePermit(ctx, receiver, permitFile, config.Scope, "linux", stage, *refresh)
	if err != nil {
		return err
	}
	if *refresh {
		return reportNodeRouteStageObservation(ctx, receiver, out,
			func(authorize func(context.Context, domain.SignedRouteStageReceipt) ([]byte, error)) (domain.SignedRouteStageObservation, error) {
				return observe(ctx, permit, key, authorize)
			})
	}
	return reportNodeRouteStageReceipt(ctx, receiver, permit, out,
		func(authorize func(context.Context) ([]byte, error)) (domain.SignedRouteStageReceipt, error) {
			return prepare(ctx, permit, key, authorize)
		})
}
