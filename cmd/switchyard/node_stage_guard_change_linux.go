//go:build linux

package main

import (
	"bytes"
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
	return executor.ChangeLinuxRouteGuard(ctx, permit, key, action, func(ctx context.Context, proof domain.SignedRouteStageReceipt,
		change *domain.RouteStageGuardChange,
	) (domain.RouteStageGuardChange, []byte, error) {
		var empty domain.RouteStageGuardChange
		raw, err := json.Marshal(proof)
		if err != nil {
			return empty, nil, err
		}
		if change == nil {
			reply, err := receiver.PrepareRouteStageGuardChange(ctx, &v1.PrepareRouteStageGuardChangeRequest{SignedReceipt: raw, Action: action})
			if err != nil {
				return empty, nil, err
			}
			var issued domain.RouteStageGuardChange
			if len(reply.Change) > 8<<10 || json.Unmarshal(reply.Change, &issued) != nil || !issued.Valid() {
				return empty, nil, domain.ErrRouteStagePermit
			}
			canonical, err := json.Marshal(issued)
			if err != nil || !bytes.Equal(canonical, reply.Change) {
				return empty, nil, domain.ErrRouteStagePermit
			}
			return issued, reply.Artifact, nil
		}
		encoded, err := json.Marshal(change)
		if err != nil {
			return empty, nil, err
		}
		reply, err := receiver.ClaimRouteStageGuardChange(ctx, &v1.ClaimRouteStageGuardChangeRequest{SignedReceipt: raw, Change: encoded})
		if err != nil {
			return empty, nil, err
		}
		return *change, reply.Artifact, nil
	})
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
