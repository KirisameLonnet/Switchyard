//go:build freebsd

package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"io"
	"time"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/agent"
	"switchyard/internal/domain"
	"switchyard/internal/platform/opnsense"
)

type nodeOPNsenseReturnConfig struct {
	Authority blockAuthorityConfig     `json:"authority"`
	Scope     domain.NodeRecoveryScope `json:"scope"`
	Receiver  nodeReceiptEndpoint      `json:"receiver"`
}

func runNodeOPNsenseFollowStages(args []string, out io.Writer) error {
	return runNodeStageFollow("node-opnsense-follow-stages", args, out, func(path, managementPath string) (nodeStageFollowConfig, error) {
		var config nodeOPNsenseReturnConfig
		if readAuthorizeInput(path, &config, 128<<10) != nil {
			return nodeStageFollowConfig{}, domain.ErrRouteStagePermit
		}
		var management *opnsense.ManagementPath
		if managementPath != "" {
			management = &opnsense.ManagementPath{}
			if readAuthorizeInput(managementPath, management, 128<<10) != nil {
				return nodeStageFollowConfig{}, opnsense.ErrManagementPath
			}
		}
		result := opnsenseRouteStageFollowConfig(config.Scope, management)
		result.authority, result.receiver = config.Authority, config.Receiver
		return result, nil
	})
}

func enrolledRouteStageConfig(ctx context.Context, _ string, state localEnrollmentState, credential *v1.NodeCredential,
	scope domain.NodeRecoveryScope,
) (nodeStageFollowConfig, bool) {
	if state.Platform != string(domain.NodeEnrollmentOPNsense) || scope.NamespaceID != "root" || agent.VerifyOPNsenseRecoveryWatch() != nil {
		return nodeStageFollowConfig{}, false
	}
	management, err := discoverEnrolledOPNsenseManagement(ctx, state, credential)
	if err != nil {
		return nodeStageFollowConfig{}, false
	}
	return opnsenseRouteStageFollowConfig(scope, &management), true
}

func opnsenseRouteStageFollowConfig(scope domain.NodeRecoveryScope, management *opnsense.ManagementPath) nodeStageFollowConfig {
	result := nodeStageFollowConfig{scope: scope, platform: "opnsense", handlers: []nodeStageHandler{
		{domain.PrepareEgress, agent.PrepareOPNsenseRouteEgress, agent.RefreshOPNsenseRouteEgress},
		{domain.PrepareReturn, agent.PrepareOPNsenseRouteReturn, agent.RefreshOPNsenseRouteReturn},
		opnsenseProtectionStageHandler(management),
	}}
	if management != nil {
		result.handlers = append(result.handlers, opnsenseActivationStageHandler(*management))
		result.guard = func(ctx context.Context, receiver v1.RoutedReceiptServiceClient, permit domain.RouteStagePermit, key ed25519.PrivateKey) error {
			return reportOPNsenseRouteGuard(ctx, receiver, permit, key, io.Discard)
		}
		result.protect = func(ctx context.Context, receiver v1.RoutedReceiptServiceClient, permit domain.RouteStagePermit, key ed25519.PrivateKey) (string, error) {
			return changeOPNsenseStageGuard(ctx, receiver, *management, permit, key, "protect")
		}
	}
	return result
}

func opnsenseProtectionStageHandler(management *opnsense.ManagementPath) nodeStageHandler {
	return nodeStageHandler{stage: domain.ProtectIngress,
		prepare: func(ctx context.Context, permit domain.RouteStagePermit, key ed25519.PrivateKey, authorize func(context.Context) ([]byte, error)) (domain.SignedRouteStageReceipt, error) {
			return agent.ProtectOPNsenseRouteIngressWithManagement(ctx, management, permit, key, authorize)
		},
		observe: agent.RefreshOPNsenseRouteIngress,
	}
}

func opnsenseActivationStageHandler(management opnsense.ManagementPath) nodeStageHandler {
	return nodeStageHandler{stage: domain.ActivateIngress,
		prepare: func(ctx context.Context, permit domain.RouteStagePermit, key ed25519.PrivateKey,
			authorize func(context.Context) ([]byte, error),
		) (domain.SignedRouteStageReceipt, error) {
			return agent.ActivateOPNsenseRouteIngress(ctx, management, permit, key, authorize)
		},
		observe: func(ctx context.Context, permit domain.RouteStagePermit, key ed25519.PrivateKey,
			authorize func(context.Context, domain.SignedRouteStageReceipt) ([]byte, error),
		) (domain.SignedRouteStageObservation, error) {
			return agent.RefreshOPNsenseRouteActivation(ctx, management, permit, key, authorize)
		},
	}
}

func runNodeOPNsensePrepareStage(command string, args []string, out io.Writer) error {
	usage := "usage: switchyard " + command + " --config FILE --sign-key FILE [--permit FILE] [--refresh]"
	activate := command == "node-opnsense-activate-ingress"
	protect := command == "node-opnsense-protect-ingress"
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile, permitFile, signKey, managementFile singleArgument
	flags.Var(&configFile, "config", "")
	flags.Var(&permitFile, "permit", "")
	flags.Var(&signKey, "sign-key", "")
	if activate {
		flags.Var(&managementFile, "management", "")
		usage += " --management FILE"
	} else if protect {
		flags.Var(&managementFile, "management", "")
		usage += " [--management FILE]"
	}
	refresh := flags.Bool("refresh", false, "observe the previously confirmed stage")
	var guard bool
	if activate {
		flags.BoolVar(&guard, "observe-protection", false, "measure the active OPNsense ingress guard")
		usage += " [--observe-protection]"
	}
	if flags.Parse(args) != nil || flags.NArg() != 0 || !configFile.set || !signKey.set || activate && !managementFile.set || guard && *refresh {
		return errors.New(usage)
	}
	var config nodeOPNsenseReturnConfig
	if readAuthorizeInput(configFile.value, &config, 128<<10) != nil {
		return domain.ErrRouteStagePermit
	}
	var management opnsense.ManagementPath
	if managementFile.set && readAuthorizeInput(managementFile.value, &management, 128<<10) != nil {
		return opnsense.ErrManagementPath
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
		handler := opnsenseProtectionStageHandler(nil)
		if managementFile.set {
			handler = opnsenseProtectionStageHandler(&management)
		}
		prepare, observe = handler.prepare, handler.observe
	case "node-opnsense-activate-ingress":
		handler := opnsenseActivationStageHandler(management)
		stage, prepare, observe = handler.stage, handler.prepare, handler.observe
	}
	permit, err := readNodeRouteStagePermit(ctx, receiver, permitFile, config.Scope, "opnsense", stage, *refresh || guard)
	if err != nil {
		return err
	}
	if guard {
		return reportOPNsenseRouteGuard(ctx, receiver, permit, key, out)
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
