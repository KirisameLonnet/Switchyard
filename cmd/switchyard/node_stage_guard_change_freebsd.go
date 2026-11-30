//go:build freebsd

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
	"switchyard/internal/platform/opnsense"
)

func changeOPNsenseStageGuard(ctx context.Context, receiver v1.RoutedReceiptServiceClient, management opnsense.ManagementPath,
	permit domain.RouteStagePermit, key ed25519.PrivateKey, action string,
) (string, error) {
	return agent.ChangeOPNsenseRouteGuard(ctx, management, permit, key, action, routeStageGuardAuthorizer(receiver, action))
}

func runNodeOPNsenseChangeGuard(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("node-opnsense-change-guard", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile, signKey, managementFile, action singleArgument
	flags.Var(&configFile, "config", "")
	flags.Var(&signKey, "sign-key", "")
	flags.Var(&managementFile, "management", "")
	flags.Var(&action, "action", "")
	if flags.Parse(args) != nil || flags.NArg() != 0 || !configFile.set || !signKey.set || !managementFile.set || !action.set || action.value != "protect" && action.value != "resume" {
		return errors.New("usage: switchyard node-opnsense-change-guard --config FILE --management FILE --sign-key FILE --action protect|resume")
	}
	var config nodeOPNsenseReturnConfig
	var management opnsense.ManagementPath
	if readAuthorizeInput(configFile.value, &config, 128<<10) != nil || readAuthorizeInput(managementFile.value, &management, 128<<10) != nil {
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
	current, err := discoverNodeRouteStage(ctx, receiver, config.Scope, "opnsense", domain.ActivateIngress)
	if err != nil {
		return err
	}
	if !current.Recorded {
		return domain.ErrRouteStagePermit
	}
	state, err := changeOPNsenseStageGuard(ctx, receiver, management, current.Permit, key, action.value)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(nodeStageEvent{Stage: domain.ActivateIngress, OperationID: current.Permit.OperationID, State: state})
}

func reportOPNsenseRouteGuard(ctx context.Context, receiver v1.RoutedReceiptServiceClient, permit domain.RouteStagePermit, key ed25519.PrivateKey, out io.Writer) error {
	sample, err := agent.ObserveOPNsenseRouteGuard(ctx, permit, key, func(ctx context.Context, proof domain.SignedRouteStageReceipt) ([]byte, error) {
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
