package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"switchyard/internal/adapters/etcd"
	"switchyard/internal/adapters/postgres"
)

type identityMaintenanceConfig struct {
	PostgresDSN      string `json:"postgresDSN"`
	PrincipalBinding string `json:"principalBinding"`
}

type maintenanceConfig struct {
	Intent   serveETCD                  `json:"etcd"`
	Recovery serveRecovery              `json:"recoveryAuthority"`
	Identity *identityMaintenanceConfig `json:"identity,omitempty"`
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
	if config.Identity != nil && (config.Identity.PostgresDSN == "" || config.Identity.PrincipalBinding == "") {
		return errors.New("invalid identity maintenance configuration")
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
		config.Recovery.AuthorityID, config.Recovery.Epoch, etcd.Timeouts{})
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
	if err := maintenance.Enter(ctx, intent, config.Intent.Root); err != nil {
		return err
	}
	if config.Identity == nil {
		return nil
	}
	pool, err := pgxpool.New(ctx, config.Identity.PostgresDSN)
	if err != nil {
		return errors.New("identity maintenance database is unavailable")
	}
	defer pool.Close()
	return postgres.WaitIdentityQuiesced(ctx, pool, config.Identity.PrincipalBinding)
}
