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
	"switchyard/internal/domain"
)

type nodeActivationConfig struct {
	nodePreparationConfig
	Authority   blockAuthorityConfig `json:"authority"`
	OperationID string               `json:"operationId"`
	JournalDir  string               `json:"journalDir"`
}

func runNodeOperation(command string, args []string, out io.Writer) error {
	usage := errors.New("usage: switchyard " + command + " --config FILE --plan FILE")
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile, planFile singleArgument
	flags.Var(&configFile, "config", "")
	flags.Var(&planFile, "plan", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !configFile.set || !planFile.set {
		return usage
	}
	var config nodeActivationConfig
	if readAuthorizeInput(configFile.value, &config, 128<<10) != nil || config.Authority.Intent.Root == "" ||
		config.OperationID == "" || config.JournalDir == "" {
		return errors.New("invalid private node activation configuration")
	}
	program, err := loadBlockPlan(planFile.value, config.nodePreparationConfig)
	if err != nil {
		return err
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
	if maintenance != nil {
		assignment := func(ctx context.Context) (domain.SealedBlockAssignment, error) {
			return maintenance.ReadSealedInitialBlock(ctx, intentClient, intent.Root, lease.TenantID, lease.NodeID, lease.Namespace, config.OperationID)
		}
		watermark, err := agent.InspectInitialBlock(ctx, config.JournalDir, config.NFTPath, lease, program, config.PlanHash, assignment)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(watermark)
	}
	authorize := func(ctx context.Context) (domain.InitialBlockPermit, error) {
		return authority.Read(ctx, intentClient, intent.Root, lease.TenantID, lease.NodeID, lease.Namespace, config.OperationID)
	}
	receipt, err := agent.ApplyInitialBlock(ctx, config.JournalDir, config.NFTPath, lease, program, config.PlanHash, authorize)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(receipt)
}
