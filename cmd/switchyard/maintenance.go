package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"

	"switchyard/internal/adapters/etcd"
)

type maintenanceConfig struct {
	Intent   serveETCD     `json:"etcd"`
	Recovery serveRecovery `json:"recoveryAuthority"`
}

func runMaintenance(args []string) error {
	flags := flag.NewFlagSet("maintenance", flag.ContinueOnError)
	path := flags.String("config", "", "private operator configuration file")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *path == "" || flags.NArg() != 0 {
		return errors.New("usage: switchyard maintenance --config FILE")
	}
	raw, err := readPrivateBootstrapFile(*path, 128<<10)
	if err != nil {
		return errors.New("cannot read private maintenance configuration")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var config maintenanceConfig
	if decoder.Decode(&config) != nil || decoder.Decode(new(any)) != io.EOF || config.Intent.Root == "" {
		return errors.New("invalid maintenance configuration")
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
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	maintenance, err := etcd.LoadWriterMaintenance(ctx, authority, config.Recovery.HeadKey, config.Recovery.ClusterID,
		config.Recovery.AuthorityID, config.Recovery.Epoch)
	if err != nil {
		return err
	}
	intentTLS, err := etcdClientTLS(config.Intent)
	if err != nil {
		return err
	}
	intentTLS.VerifyConnection = maintenance.VerifyPeer
	intent, err := connectETCD(config.Intent.Endpoints, intentTLS)
	if err != nil {
		return err
	}
	defer intent.Close()
	return maintenance.Enter(ctx, intent, config.Intent.Root)
}
