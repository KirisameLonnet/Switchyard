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
	"switchyard/internal/domain"
)

type recoveryReservationConfig struct {
	identityCheckpointConfig
	RestoredIntent          serveETCD `json:"restoredIntent"`
	RestoredIntentClusterID uint64    `json:"restoredIntentClusterId"`
	RestoredServerKeys      []string  `json:"restoredIntentServerKeySha256"`
	RestoredKratosKeys      []string  `json:"restoredKratosServerKeySha256,omitempty"`
	RecoveryID              string    `json:"recoveryId"`
	NextEpoch               string    `json:"nextEpoch"`
}

func runRecoveryReservation(command string, args []string, out io.Writer) error {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var file, receiptPath singleArgument
	flags.Var(&file, "config", "")
	usage := "usage: switchyard " + command + " --config FILE"
	if command == "record-node-takeover" {
		flags.Var(&receiptPath, "receipt", "")
		usage += " --receipt FILE"
	}
	if err := flags.Parse(args); err != nil || !file.set || flags.NArg() != 0 || command == "record-node-takeover" && !receiptPath.set {
		return errors.New(usage)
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
		IntentClusterID: config.RestoredIntentClusterID, IntentServerKeys: config.RestoredServerKeys,
		KratosServerKeys: config.RestoredKratosKeys, WriterCertificateDigest: hex.EncodeToString(certificate[:])}
	switch command {
	case "stage-recovered-grant-ledger", "stage-recovered-grant-fences", "prepare-node-takeover", "record-node-takeover", "confirm-node-takeover":
		return runPendingRecoveryPhase(ctx, maintenance, restored, config, target, command, receiptPath.value, out)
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

func runPendingRecoveryPhase(ctx context.Context, maintenance *etcd.WriterMaintenance, restored *clientv3.Client, config recoveryReservationConfig,
	target etcd.RecoveryTarget, command, receiptPath string, out io.Writer) error {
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
	verify := func(ctx context.Context) error {
		return postgres.VerifyStagedGrantLedger(ctx, product, kratos, pending.Identity.Identity, origin,
			pending.Grants.NextEpoch, pending.Grants.Tenants, pending.Check)
	}
	switch command {
	case "stage-recovered-grant-fences":
		result, err := pending.StageIntentGrantFences(ctx, restored, verify)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(result)
	case "prepare-node-takeover", "record-node-takeover", "confirm-node-takeover":
		if err := verify(ctx); err != nil {
			return err
		}
		return runNodeTakeoverOperator(ctx, pending, restored, command, receiptPath, out)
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

func runNodeTakeoverOperator(ctx context.Context, pending *etcd.PendingGrantRecovery, restored *clientv3.Client, command, receiptPath string, out io.Writer) error {
	switch command {
	case "prepare-node-takeover":
		round, err := pending.PrepareNodeTakeover(ctx, restored)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(round)
	case "record-node-takeover":
		var proof domain.SignedNodeTakeover
		if readAuthorizeInput(receiptPath, &proof, 16<<10) != nil {
			return domain.ErrNodeRecoveryProof
		}
		return pending.RecordNodeTakeover(ctx, restored, proof)
	case "confirm-node-takeover":
		result, err := pending.ConfirmNodeTakeover(ctx, restored)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(result)
	}
	return domain.ErrNodeRecoveryProof
}
