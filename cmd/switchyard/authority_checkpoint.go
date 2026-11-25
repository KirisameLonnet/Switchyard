package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"

	"switchyard/internal/adapters/etcd"
)

type authorityCheckpointConfig struct {
	maintenanceConfig
	RestoredClusterID uint64                `json:"restoredClusterId,omitempty"`
	ReleaseObjects    *releaseObjectsConfig `json:"releaseObjects,omitempty"`
}

func runAuthorityCheckpoint(command string, args []string, out io.Writer) error {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	file := flags.String("config", "", "private operator configuration file")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *file == "" || flags.NArg() != 0 {
		return errors.New("usage: switchyard " + command + " --config FILE")
	}
	audit := command == "audit-restore"
	var config authorityCheckpointConfig
	if err := readAuthorizeInput(*file, &config, 128<<10); err != nil ||
		config.Intent.Root == "" || audit != (config.RestoredClusterID != 0) {
		return errors.New("invalid authority checkpoint configuration")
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
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	maintenance, err := etcd.LoadWriterMaintenance(ctx, authority, config.Recovery.HeadKey, config.Recovery.ClusterID,
		config.Recovery.AuthorityID, config.Recovery.Epoch)
	if err != nil {
		return err
	}
	objects, err := openReleaseObjects(config.ReleaseObjects)
	if err != nil {
		return err
	}
	if objects != nil {
		defer objects.CloseIdleConnections()
		maintenance = maintenance.WithReleaseObjects(objects)
	}
	intentTLS, err := etcdClientTLS(config.Intent)
	if err != nil {
		return err
	}
	intentTLS.VerifyConnection = maintenance.VerifyPeer
	if audit {
		intentTLS.VerifyConnection = maintenance.VerifyRestoredPeer
	}
	intent, err := connectETCD(config.Intent.Endpoints, intentTLS)
	if err != nil {
		return err
	}
	defer intent.Close()
	var checkpoint etcd.WriterCheckpoint
	if audit {
		checkpoint, err = maintenance.CompareRestoredCheckpoint(ctx, intent, config.Intent.Root, config.RestoredClusterID)
	} else {
		checkpoint, err = maintenance.CaptureCheckpoint(ctx, intent, config.Intent.Root)
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(checkpoint)
}
