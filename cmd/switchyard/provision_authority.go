package main

import (
	"context"
	"errors"
	"flag"
	"time"

	"switchyard/internal/adapters/etcd"
)

type provisionAuthorityConfig struct {
	Intent   serveETCD       `json:"etcd"`
	Recovery serveRecovery   `json:"recoveryAuthority"`
	Head     etcd.WriterHead `json:"initialHead"`
}

func runProvisionAuthority(args []string) error {
	flags := flag.NewFlagSet("provision-authority", flag.ContinueOnError)
	file := flags.String("config", "", "private operator configuration file")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *file == "" || flags.NArg() != 0 {
		return errors.New("usage: switchyard provision-authority --config FILE")
	}
	var config provisionAuthorityConfig
	if err := readAuthorizeInput(*file, &config, 128<<10); err != nil ||
		config.Recovery.AuthorityID != config.Head.AuthorityID || config.Recovery.Epoch != config.Head.Epoch || config.Recovery.ClusterID == 0 {
		return errors.New("invalid authority provisioning configuration")
	}
	recoveryTLS, err := etcdClientTLS(config.Recovery.ETCD)
	if err != nil {
		return err
	}
	authority, err := connectETCD(config.Recovery.ETCD.Endpoints, recoveryTLS)
	if err != nil {
		return err
	}
	defer authority.Close()
	intentTLS, err := etcdClientTLS(config.Intent)
	if err != nil {
		return err
	}
	intentTLS.VerifyConnection = etcd.InitialIntentPeerVerifier(config.Head)
	intent, err := connectETCD(config.Intent.Endpoints, intentTLS)
	if err != nil {
		return err
	}
	defer intent.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return etcd.BootstrapWriterHead(ctx, authority, intent, config.Recovery.HeadKey, config.Intent.Root, config.Recovery.ClusterID, config.Head)
}
