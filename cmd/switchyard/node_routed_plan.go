package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/adapters/etcd"
)

type nodeRoutedPlanConfig struct {
	Authority blockAuthorityConfig   `json:"authority"`
	Request   etcd.RoutedPlanRequest `json:"request"`
}

func openActiveNodeAuthority(ctx context.Context, config blockAuthorityConfig) (*etcd.NodeBlockAuthority, *clientv3.Client, func(), error) {
	recovery := config.Recovery
	recoveryTLS, err := etcdClientTLS(recovery.ETCD)
	if err != nil {
		return nil, nil, nil, err
	}
	headClient, err := connectETCD(recovery.ETCD.Endpoints, recoveryTLS)
	if err != nil {
		return nil, nil, nil, err
	}
	authority, err := etcd.OpenNodeBlockAuthority(ctx, headClient, recovery.HeadKey, recovery.ClusterID, recovery.AuthorityID, recovery.Epoch, etcd.Timeouts{})
	if err != nil {
		_ = headClient.Close()
		return nil, nil, nil, err
	}
	intentTLS, err := etcdClientTLS(config.Intent)
	if err != nil {
		_ = headClient.Close()
		return nil, nil, nil, err
	}
	intentTLS.VerifyConnection = authority.VerifyPeer
	client, err := connectETCD(config.Intent.Endpoints, intentTLS)
	if err != nil {
		_ = headClient.Close()
		return nil, nil, nil, err
	}
	return authority, client, func() {
		_ = client.Close()
		_ = headClient.Close()
	}, nil
}

func runNodeRoutedPlan(args []string, out io.Writer) error {
	usage := errors.New("usage: switchyard node-routed-plan --config FILE")
	flags := flag.NewFlagSet("node-routed-plan", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile singleArgument
	flags.Var(&configFile, "config", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !configFile.set {
		return usage
	}
	var config nodeRoutedPlanConfig
	if readAuthorizeInput(configFile.value, &config, 128<<10) != nil || config.Authority.Intent.Root == "" {
		return errors.New("invalid private routed plan configuration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	authority, client, closeAuthority, err := openActiveNodeAuthority(ctx, config.Authority)
	if err != nil {
		return err
	}
	defer closeAuthority()
	result, err := authority.ReadRoutedPlan(ctx, client, config.Authority.Intent.Root, config.Request)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(result)
}
