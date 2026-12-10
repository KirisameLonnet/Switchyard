package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	v1 "switchyard/api/switchyard/v1"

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
	var tenant, resource, work singleArgument
	flags.Var(&tenant, "tenant", "")
	flags.Var(&resource, "resource", "")
	flags.Var(&work, "work", "")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *file == "" || flags.NArg() != 0 {
		return errors.New("usage: switchyard " + command + " --config FILE")
	}
	readRelease := command == "read-restored-release"
	if readRelease && (!tenant.set || !resource.set || !work.set) || !readRelease && (tenant.set || resource.set || work.set) {
		return errors.New("invalid restored release read scope")
	}
	audit := command == "audit-restore" || readRelease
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
		config.Recovery.AuthorityID, config.Recovery.Epoch, etcd.Timeouts{})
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
	if readRelease {
		row, err := maintenance.ReadRestoredRelease(ctx, intent, config.Intent.Root, config.RestoredClusterID, tenant.value, resource.value, work.value)
		if err != nil {
			return err
		}
		raw, err := protojson.Marshal(&v1.GetCommitWorkArtifactResponse{TenantId: row.TenantID, ResourceId: row.ResourceID, WorkId: row.WorkID,
			Revision: row.Revision, PlanHash: row.PlanHash, ArtifactDigest: row.ArtifactDigest, Artifact: row.Artifact.Content})
		if err != nil {
			return err
		}
		_, err = out.Write(append(raw, '\n'))
		return err
	}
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
