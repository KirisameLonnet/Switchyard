//go:build freebsd

package main

import (
	"context"
	"encoding/json"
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

func runNodeOPNsensePrepareReturn(args []string, out io.Writer) error {
	usage := errors.New("usage: switchyard node-opnsense-prepare-return --config FILE --permit FILE --sign-key FILE")
	flags := flag.NewFlagSet("node-opnsense-prepare-return", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile, permitFile, signKey singleArgument
	flags.Var(&configFile, "config", "")
	flags.Var(&permitFile, "permit", "")
	flags.Var(&signKey, "sign-key", "")
	if flags.Parse(args) != nil || flags.NArg() != 0 || !configFile.set || !permitFile.set || !signKey.set {
		return usage
	}
	var config nodeOPNsenseReturnConfig
	var permit domain.RouteStagePermit
	if readAuthorizeInput(configFile.value, &config, 128<<10) != nil || readAuthorizeInput(permitFile.value, &permit, 128<<10) != nil ||
		!permit.Valid() || permit.Target.Stage != domain.PrepareReturn || permit.Target.Platform != "opnsense" ||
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
	permitRaw, err := json.Marshal(permit)
	if err != nil {
		return err
	}
	connection, err := openNodeReceiptConnection(config.Receiver)
	if err != nil {
		return err
	}
	defer connection.Close()
	receiver := v1.NewRoutedReceiptServiceClient(connection)
	authorize := func(ctx context.Context) ([]byte, error) {
		reply, err := receiver.ClaimRouteStage(ctx, &v1.ClaimRouteStageRequest{Permit: permitRaw})
		if err != nil {
			return nil, err
		}
		return reply.Artifact, nil
	}
	proof, err := agent.PrepareOPNsenseRouteReturn(ctx, permit, key, authorize)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(proof)
	if err != nil {
		return err
	}
	if _, err := receiver.RecordRouteStageReceipt(ctx, &v1.RecordRouteStageReceiptRequest{SignedReceipt: raw}); err != nil {
		return err
	}
	_, err = out.Write(append(raw, '\n'))
	return err
}
