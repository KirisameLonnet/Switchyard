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

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/adapters/etcd"
	"switchyard/internal/adapters/postgres"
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
	target := etcd.RecoveryTarget{Epoch: config.NextEpoch, IntentRoot: config.IntentRoot,
		IntentClusterID: config.RestoredIntentClusterID, IntentServerKeys: config.RestoredServerKeys, WriterCertificateDigest: hex.EncodeToString(certificate[:])}
	if command == "stage-recovered-grant-ledger" || command == "stage-recovered-grant-fences" {
		return stageRecoveredGrants(ctx, maintenance, restored, config, target, command, out)
	}
	prepareGrants := command == "prepare-recovered-grants"
	identity, grants, err := readRecoveryIdentityState(ctx, config.identityCheckpointConfig, prepareGrants)
	if err != nil {
		return err
	}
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

func stageRecoveredGrants(ctx context.Context, maintenance *etcd.WriterMaintenance, restored *clientv3.Client, config recoveryReservationConfig,
	target etcd.RecoveryTarget, command string, out io.Writer) error {
	pending, err := maintenance.OpenPendingGrantRecovery(ctx, config.RecoveryID, target)
	if err != nil {
		return err
	}
	origin := *pending.Reservation.NextHead.IdentityOrigin
	if origin.PrincipalBinding != config.PrincipalBinding || origin.Product.ClusterID != config.ProductClusterID ||
		origin.Kratos.ClusterID != config.KratosClusterID || origin.Kratos.Schema != config.KratosSchema {
		return etcd.ErrIdentityCheckpointMismatch
	}
	product, err := openRecoveryIdentityPool(ctx, config.ProductDSN)
	if err != nil {
		return err
	}
	defer product.Close()
	kratos, err := openRecoveryIdentityPool(ctx, config.KratosDSN)
	if err != nil {
		return err
	}
	defer kratos.Close()
	if command == "stage-recovered-grant-fences" {
		verify := func(ctx context.Context) error {
			return postgres.VerifyStagedGrantLedger(ctx, product, kratos, pending.Identity.Identity, origin,
				pending.Grants.NextEpoch, pending.Grants.Tenants, pending.Check)
		}
		result, err := pending.StageIntentGrantFences(ctx, restored, verify)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(result)
	}
	check := func(ctx context.Context) error {
		return pending.CheckRestoredGrantFences(ctx, restored)
	}
	if err := check(ctx); err != nil {
		return err
	}
	if err := postgres.StageRecoveredGrantLedger(ctx, product, kratos, pending.Identity.Identity, origin, pending.Grants.NextEpoch, pending.Grants.Tenants, check); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(struct {
		State             string `json:"state"`
		NextEpoch         string `json:"nextEpoch"`
		ReservationDigest string `json:"reservationSha256"`
		Tenants           int    `json:"tenantCount"`
	}{"staged", pending.Grants.NextEpoch, pending.Grants.ReservationDigest, len(pending.Grants.Tenants)})
}
