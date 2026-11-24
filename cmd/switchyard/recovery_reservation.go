package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"

	"switchyard/internal/adapters/etcd"
)

type recoveryReservationConfig struct {
	identityCheckpointConfig
	RestoredIntent          serveETCD `json:"restoredIntent"`
	RestoredIntentClusterID uint64    `json:"restoredIntentClusterId"`
	RestoredServerKeys      []string  `json:"restoredIntentServerKeySha256"`
	RecoveryID              string    `json:"recoveryId"`
	NextEpoch               string    `json:"nextEpoch"`
}

func runRecoveryReservation(command string, args []string, out io.Writer) error {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var file singleArgument
	flags.Var(&file, "config", "")
	if err := flags.Parse(args); err != nil || !file.set || flags.NArg() != 0 {
		return errors.New("usage: switchyard " + command + " --config FILE")
	}
	var config recoveryReservationConfig
	if readAuthorizeInput(file.value, &config, 256<<10) != nil || !config.valid() || config.RecoveryID == "" || config.NextEpoch == "" ||
		config.RestoredIntent.Root != config.IntentRoot || config.RestoredIntentClusterID == 0 || len(config.RestoredServerKeys) == 0 {
		return errors.New("invalid private recovery reservation configuration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	maintenance, closeAuthority, err := openRecoveryMaintenance(ctx, config.Recovery)
	if err != nil {
		return err
	}
	defer closeAuthority()
	if _, err := maintenance.RequireIntentCheckpoint(ctx, config.IntentRoot); err != nil {
		return err
	}
	transport, err := etcdClientTLS(config.RestoredIntent)
	if err != nil {
		return err
	}
	certificate := sha256.Sum256(transport.Certificates[0].Certificate[0])
	verifyCandidate := etcd.InitialIntentPeerVerifier(etcd.WriterHead{IntentServerKeys: config.RestoredServerKeys})
	transport.VerifyConnection = func(state tls.ConnectionState) error {
		if err := maintenance.VerifyRestoredPeer(state); err != nil {
			return err
		}
		return verifyCandidate(state)
	}
	restored, err := connectETCD(config.RestoredIntent.Endpoints, transport)
	if err != nil {
		return err
	}
	defer restored.Close()
	prepareGrants := command == "prepare-recovered-grants"
	identity, grants, err := readRecoveryIdentityState(ctx, config.identityCheckpointConfig, prepareGrants)
	if err != nil {
		return err
	}
	target := etcd.RecoveryTarget{Epoch: config.NextEpoch, IntentRoot: config.IntentRoot,
		IntentClusterID: config.RestoredIntentClusterID, IntentServerKeys: config.RestoredServerKeys, WriterCertificateDigest: hex.EncodeToString(certificate[:])}
	if prepareGrants {
		plan, err := maintenance.PrepareSuccessorGrants(ctx, restored, identity, grants, config.RecoveryID, target)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(plan)
	}
	reservation, err := maintenance.ReserveSuccessor(ctx, restored, identity, config.RecoveryID, target)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(reservation)
}
