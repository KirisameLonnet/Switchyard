package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"

	"switchyard/internal/adapters/etcd"
	"switchyard/internal/domain"
)

type nodeRecoveryConfig struct {
	Intent         serveETCD             `json:"etcd"`
	Recovery       serveRecovery         `json:"recoveryAuthority"`
	RecoveryID     string                `json:"recoveryId"`
	PreviousID     string                `json:"previousRecoveryId,omitempty"`
	ReleaseObjects *releaseObjectsConfig `json:"releaseObjects,omitempty"`
}

func runNodeRecovery(command string, args []string, out io.Writer) error {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile, proofFile singleArgument
	flags.Var(&configFile, "config", "")
	flags.Var(&proofFile, "proof", "")
	record := command == "record-node-recovery" || command == "record-route-recovery"
	prepare := command == "prepare-node-recovery" || command == "prepare-route-recovery"
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !configFile.set || record != proofFile.set {
		return errors.New("invalid arguments for " + command)
	}
	var config nodeRecoveryConfig
	if readAuthorizeInput(configFile.value, &config, 128<<10) != nil || config.Intent.Root == "" ||
		config.RecoveryID == "" || !prepare && config.PreviousID != "" {
		return errors.New("invalid private node recovery configuration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	recovery := config.Recovery
	transport, err := etcdClientTLS(recovery.ETCD)
	if err != nil {
		return err
	}
	authority, err := connectETCD(recovery.ETCD.Endpoints, transport)
	if err != nil {
		return err
	}
	defer authority.Close()
	maintenance, err := etcd.LoadWriterMaintenance(ctx, authority, recovery.HeadKey, recovery.ClusterID, recovery.AuthorityID, recovery.Epoch, etcd.Timeouts{})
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
	switch command {
	case "prepare-node-recovery", "prepare-route-recovery":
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
		if command == "prepare-route-recovery" {
			round, err := maintenance.PrepareRouteRecovery(ctx, intent, config.Intent.Root, config.RecoveryID, config.PreviousID)
			if err != nil {
				return err
			}
			return json.NewEncoder(out).Encode(round)
		}
		round, err := maintenance.PrepareNodeRecovery(ctx, intent, config.Intent.Root, config.RecoveryID, config.PreviousID)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(round)
	case "record-node-recovery":
		var proof domain.SignedNodeRecovery
		if readAuthorizeInput(proofFile.value, &proof, 16<<10) != nil {
			return domain.ErrNodeRecoveryProof
		}
		return maintenance.RecordNodeRecovery(ctx, config.Intent.Root, config.RecoveryID, proof)
	case "record-route-recovery":
		var proof domain.SignedRouteRecovery
		if readAuthorizeInput(proofFile.value, &proof, 256<<10) != nil {
			return domain.ErrNodeRecoveryProof
		}
		return maintenance.RecordRouteRecovery(ctx, config.Intent.Root, config.RecoveryID, proof)
	case "confirm-route-recovery":
		result, err := maintenance.ConfirmRouteRecovery(ctx, config.Intent.Root, config.RecoveryID)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(result)
	case "confirm-node-recovery":
		result, err := maintenance.ConfirmNodeRecovery(ctx, config.Intent.Root, config.RecoveryID)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(result)
	default:
		return errors.New("unknown node recovery command")
	}
}
