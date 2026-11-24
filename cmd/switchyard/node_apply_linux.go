//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"

	"switchyard/internal/adapters/etcd"
	"switchyard/internal/agent"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

type nodeActivationConfig struct {
	nodePreparationConfig
	Authority   blockAuthorityConfig `json:"authority"`
	OperationID string               `json:"operationId"`
	JournalDir  string               `json:"journalDir"`
}

func runNodeOperation(command string, args []string, out io.Writer) error {
	usage := errors.New("usage: switchyard " + command + " --config FILE [--plan FILE]")
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile, planFile singleArgument
	flags.Var(&configFile, "config", "")
	flags.Var(&planFile, "plan", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !configFile.set {
		return usage
	}
	var config nodeActivationConfig
	if readAuthorizeInput(configFile.value, &config, 128<<10) != nil || config.Authority.Intent.Root == "" ||
		config.OperationID == "" || config.JournalDir == "" {
		return errors.New("invalid private node activation configuration")
	}
	var program domain.LinuxBlockProgram
	if planFile.set {
		var err error
		program, err = loadBlockPlan(planFile.value, config.nodePreparationConfig)
		if err != nil {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	recovery := config.Authority.Recovery
	recoveryTLS, err := etcdClientTLS(recovery.ETCD)
	if err != nil {
		return err
	}
	headClient, err := connectETCD(recovery.ETCD.Endpoints, recoveryTLS)
	if err != nil {
		return err
	}
	defer headClient.Close()
	intent := config.Authority.Intent
	intentTLS, err := etcdClientTLS(intent)
	if err != nil {
		return err
	}
	var maintenance *etcd.WriterMaintenance
	var authority *etcd.NodeBlockAuthority
	if command == "node-inspect" {
		maintenance, err = etcd.LoadWriterMaintenance(ctx, headClient, recovery.HeadKey, recovery.ClusterID, recovery.AuthorityID, recovery.Epoch)
		if err != nil {
			return err
		}
		intentTLS.VerifyConnection = maintenance.VerifyPeer
	} else {
		authority, err = etcd.OpenNodeBlockAuthority(ctx, headClient, recovery.HeadKey, recovery.ClusterID, recovery.AuthorityID, recovery.Epoch)
		if err != nil {
			return err
		}
		intentTLS.VerifyConnection = authority.VerifyPeer
	}
	intentClient, err := connectETCD(intent.Endpoints, intentTLS)
	if err != nil {
		return err
	}
	defer intentClient.Close()
	lease := config.Lease
	planHash := config.PlanHash
	fetchPublished := !planFile.set
	loadPublished := func(permit domain.InitialBlockPermit, artifact []byte) error {
		if permit.ReleaseWorkID == "" || planHash != "" && planHash != permit.PlanHash {
			return etcd.ErrBlockRelease
		}
		planHash = permit.PlanHash
		var err error
		program, err = compiler.VerifyLinuxBlockArtifact(artifact, lease.TenantID, lease.NodeID, lease.Namespace, planHash)
		return err
	}
	if maintenance != nil {
		assignment := func(ctx context.Context) (domain.SealedBlockAssignment, error) {
			return maintenance.ReadSealedInitialBlock(ctx, intentClient, intent.Root, lease.TenantID, lease.NodeID, lease.Namespace, config.OperationID)
		}
		if fetchPublished {
			sealed, err := assignment(ctx)
			if err != nil {
				return err
			}
			if err := loadPublished(sealed.Permit, sealed.Artifact); err != nil {
				return err
			}
		}
		watermark, err := agent.InspectInitialBlock(ctx, config.JournalDir, config.NFTPath, lease, program, planHash, assignment)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(watermark)
	}
	assignment := func(ctx context.Context) (domain.InitialBlockAssignment, error) {
		return authority.Read(ctx, intentClient, intent.Root, lease.TenantID, lease.NodeID, lease.Namespace, config.OperationID)
	}
	if fetchPublished {
		current, err := assignment(ctx)
		if err != nil {
			return err
		}
		if err := loadPublished(current.Permit, current.Artifact); err != nil {
			return err
		}
	}
	authorize := func(ctx context.Context) (domain.InitialBlockPermit, error) {
		current, err := assignment(ctx)
		if err != nil {
			return domain.InitialBlockPermit{}, err
		}
		if fetchPublished != (current.Permit.ReleaseWorkID != "") {
			return domain.InitialBlockPermit{}, etcd.ErrBlockRelease
		}
		return current.Permit, nil
	}
	receipt, err := agent.ApplyInitialBlock(ctx, config.JournalDir, config.NFTPath, lease, program, planHash, authorize)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(receipt)
}
