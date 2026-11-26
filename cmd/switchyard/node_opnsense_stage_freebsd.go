//go:build freebsd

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

type nodeOPNsenseReturnConfig struct {
	Authority blockAuthorityConfig     `json:"authority"`
	Scope     domain.NodeRecoveryScope `json:"scope"`
	Receiver  nodeReceiptEndpoint      `json:"receiver"`
}

func runNodeOPNsenseFollowStages(args []string, out io.Writer) error {
	return runNodeStageFollow("node-opnsense-follow-stages", args, out, func(path string) (nodeStageFollowConfig, error) {
		var config nodeOPNsenseReturnConfig
		if readAuthorizeInput(path, &config, 128<<10) != nil {
			return nodeStageFollowConfig{}, domain.ErrRouteStagePermit
		}
		handlers := []nodeStageHandler{
			{domain.PrepareEgress, agent.PrepareOPNsenseRouteEgress, agent.RefreshOPNsenseRouteEgress},
			{domain.PrepareReturn, agent.PrepareOPNsenseRouteReturn, agent.RefreshOPNsenseRouteReturn},
			{domain.ProtectIngress, agent.ProtectOPNsenseRouteIngress, agent.RefreshOPNsenseRouteIngress},
		}
		return nodeStageFollowConfig{config.Authority, config.Scope, config.Receiver, "opnsense", handlers}, nil
	})
}

func runNodeOPNsensePrepareStage(command string, args []string, out io.Writer) error {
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
	var config nodeOPNsenseReturnConfig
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
	prepare, observe := agent.PrepareOPNsenseRouteReturn, agent.RefreshOPNsenseRouteReturn
	switch command {
	case "node-opnsense-prepare-egress":
		stage = domain.PrepareEgress
		prepare, observe = agent.PrepareOPNsenseRouteEgress, agent.RefreshOPNsenseRouteEgress
	case "node-opnsense-protect-ingress":
		stage = domain.ProtectIngress
		prepare, observe = agent.ProtectOPNsenseRouteIngress, agent.RefreshOPNsenseRouteIngress
	}
	permit, err := readNodeRouteStagePermit(ctx, receiver, permitFile, config.Scope, "opnsense", stage, *refresh)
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
