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

type nodeLinuxReturnConfig struct {
	Authority blockAuthorityConfig     `json:"authority"`
	Scope     domain.NodeRecoveryScope `json:"scope"`
	Receiver  nodeReceiptEndpoint      `json:"receiver"`
	// LocalPolicy is the node's optional declaration of local-originated
	// traffic classes. Empty means the node installs no OUTPUT policy.
	LocalPolicy *domain.LinuxLocalPolicy `json:"localPolicy,omitempty"`
	agent.RoutedExecutor
}

func runNodeRoutedFollowStages(args []string, out io.Writer) error {
	return runNodeStageFollow("node-routed-follow-stages", args, out, func(path, _ string) (nodeStageFollowConfig, error) {
		var config nodeLinuxReturnConfig
		if readAuthorizeInput(path, &config, 128<<10) != nil {
			return nodeStageFollowConfig{}, domain.ErrRouteStagePermit
		}
		follow := linuxRouteStageFollowConfig(config.Scope, config.RoutedExecutor)
		follow.authority, follow.receiver = config.Authority, config.Receiver
		if config.LocalPolicy != nil {
			declared := *config.LocalPolicy
			follow.localPolicy = &declared
			executor := config.RoutedExecutor
			follow.installLocal = func(ctx context.Context, permit domain.RouteStagePermit, key ed25519.PrivateKey) error {
				return executor.InstallConfirmedLocalPolicy(ctx, permit, declared, key)
			}
			follow.localInstalls = &nodeStageLocalInstalls{}
		}
		return follow, nil
	})
}

func linuxRouteStageFollowConfig(scope domain.NodeRecoveryScope, executor agent.RoutedExecutor) nodeStageFollowConfig {
	return nodeStageFollowConfig{scope: scope, platform: "linux",
		offlineRestore: func(operationID string, key ed25519.PrivateKey) *nodeStageOfflineRestore {
			marker, found := executor.OfflineRestoreMarker(scope, key)
			if !found || marker.Permit.OperationID != operationID {
				return nil
			}
			return &nodeStageOfflineRestore{WorkID: marker.Permit.Assignment.Release.WorkID,
				Revision: marker.Permit.Assignment.Release.Revision, PlanHash: marker.Permit.Assignment.Release.PlanHash,
				GuardDigest: marker.GuardDigest, ClassifierDigest: marker.ClassifierDigest, ObservedAt: marker.ObservedAt}
		},
		handlers: []nodeStageHandler{
			{domain.PrepareEgress, executor.PrepareLinuxRouteEgress, executor.RefreshLinuxRouteEgress},
			{domain.PrepareReturn, executor.PrepareLinuxRouteReturn, executor.RefreshLinuxRouteReturn},
			{domain.ProtectIngress, executor.ProtectLinuxRouteIngress, executor.RefreshLinuxRouteProtection},
			{domain.ActivateIngress, executor.ActivateLinuxRouteIngress, executor.RefreshLinuxRouteActivation},
		},
		guard: func(ctx context.Context, receiver v1.RoutedReceiptServiceClient, permit domain.RouteStagePermit, key ed25519.PrivateKey) error {
			return reportLinuxRouteGuard(ctx, executor, receiver, permit, key, io.Discard)
		},
		recover: executor.RecoverExpiredLinuxActivation,
		protect: func(ctx context.Context, receiver v1.RoutedReceiptServiceClient, permit domain.RouteStagePermit, key ed25519.PrivateKey) (string, error) {
			return changeLinuxStageGuard(ctx, receiver, executor, permit, key, "protect")
		},
	}
}

func runNodeRoutedRecoverActivation(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("node-routed-recover-activation", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile, signKey singleArgument
	flags.Var(&configFile, "config", "")
	flags.Var(&signKey, "sign-key", "")
	if flags.Parse(args) != nil || flags.NArg() != 0 || !configFile.set || !signKey.set {
		return errors.New("usage: switchyard node-routed-recover-activation --config FILE --sign-key FILE")
	}
	var config nodeLinuxReturnConfig
	if readAuthorizeInput(configFile.value, &config, 128<<10) != nil {
		return domain.ErrRouteStagePermit
	}
	key, err := readLocalRoutedSigningKey(signKey.value)
	if err != nil {
		return err
	}
	defer clear(key)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	restored, err := config.RecoverExpiredLinuxActivation(ctx, config.Scope, key)
	if err != nil {
		return err
	}
	state := "idle"
	if restored {
		state = "restored"
	}
	return json.NewEncoder(out).Encode(nodeStageEvent{Stage: domain.ActivateIngress, State: state})
}

func runNodeRoutedPrepareStage(command string, args []string, out io.Writer) error {
	usage := "usage: switchyard " + command + " --config FILE --sign-key FILE [--permit FILE] [--refresh]"
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile, permitFile, signKey singleArgument
	flags.Var(&configFile, "config", "")
	flags.Var(&permitFile, "permit", "")
	flags.Var(&signKey, "sign-key", "")
	refresh := flags.Bool("refresh", false, "observe the previously confirmed stage")
	var guard bool
	if command == "node-routed-activate-ingress" {
		flags.BoolVar(&guard, "observe-protection", false, "measure the active Linux ingress guard")
		usage += " [--observe-protection]"
	}
	if flags.Parse(args) != nil || flags.NArg() != 0 || !configFile.set || !signKey.set || guard && *refresh {
		return errors.New(usage)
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
	permit, err := readNodeRouteStagePermit(ctx, receiver, permitFile, config.Scope, "linux", stage, *refresh || guard)
	if err != nil {
		return err
	}
	if guard {
		return reportLinuxRouteGuard(ctx, config.RoutedExecutor, receiver, permit, key, out)
	}
	if *refresh {
		return reportNodeRouteStageObservation(ctx, receiver, out,
			func(authorize func(context.Context, domain.SignedRouteStageReceipt) ([]byte, error)) (domain.SignedRouteStageObservation, error) {
				return observe(ctx, permit, key, authorize)
			})
	}
	return reportNodeRouteStageReceipt(ctx, receiver, permit, out,
		func(ctx context.Context, authorize func(context.Context) ([]byte, error)) (domain.SignedRouteStageReceipt, error) {
			return prepare(ctx, permit, key, authorize)
		}, nil)
}

func reportLinuxRouteGuard(ctx context.Context, executor agent.RoutedExecutor, receiver v1.RoutedReceiptServiceClient,
	permit domain.RouteStagePermit, key ed25519.PrivateKey, out io.Writer,
) error {
	sample, err := executor.ObserveLinuxRouteGuard(ctx, permit, key, func(ctx context.Context, proof domain.SignedRouteStageReceipt) ([]byte, error) {
		raw, err := json.Marshal(proof)
		if err != nil {
			return nil, err
		}
		reply, err := receiver.ClaimRouteStageGuardObservation(ctx, &v1.ClaimRouteStageGuardObservationRequest{SignedActivationReceipt: raw})
		if err != nil {
			return nil, err
		}
		return reply.Artifact, nil
	})
	if err != nil {
		return err
	}
	raw, err := json.Marshal(sample)
	if err != nil {
		return err
	}
	if _, err := receiver.RecordRouteStageGuardObservation(ctx, &v1.RecordRouteStageGuardObservationRequest{SignedObservation: raw}); err != nil {
		return err
	}
	_, err = out.Write(append(raw, '\n'))
	return err
}
