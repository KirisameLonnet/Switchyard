package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/adapters/etcd"
	"switchyard/internal/adapters/postgres"
	"switchyard/internal/auth/oryauth"
	"switchyard/internal/domain"
)

type recoveryReservationConfig struct {
	identityCheckpointConfig
	RestoredIntent          serveETCD             `json:"restoredIntent"`
	RestoredIntentOperator  *serveETCD            `json:"restoredIntentOperator,omitempty"`
	RestoredIntentClusterID uint64                `json:"restoredIntentClusterId"`
	RestoredServerKeys      []string              `json:"restoredIntentServerKeySha256"`
	RestoredKratosKeys      []string              `json:"restoredKratosServerKeySha256,omitempty"`
	RestoredKratos          recoveryKratos        `json:"restoredKratos,omitempty"`
	RecoveryID              string                `json:"recoveryId"`
	NextEpoch               string                `json:"nextEpoch"`
	ReleaseObjects          *releaseObjectsConfig `json:"releaseObjects,omitempty"`
}

type recoveryKratos struct {
	Endpoint string `json:"endpoint"`
	CAPEM    string `json:"caPem"`
}

func runRecoveryReservation(command string, args []string, out io.Writer) error {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var file, receiptPath singleArgument
	flags.Var(&file, "config", "")
	usage := "usage: switchyard " + command + " --config FILE"
	recordTakeover := command == "record-node-takeover" || command == "record-route-takeover"
	if recordTakeover {
		flags.Var(&receiptPath, "receipt", "")
		usage += " --receipt FILE"
	}
	if err := flags.Parse(args); err != nil || !file.set || flags.NArg() != 0 || recordTakeover && !receiptPath.set {
		return errors.New(usage)
	}
	var config recoveryReservationConfig
	if readAuthorizeInput(file.value, &config, 256<<10) != nil || !config.valid() || config.RecoveryID == "" || config.NextEpoch == "" ||
		config.RestoredIntent.Root != config.IntentRoot || config.RestoredIntentClusterID == 0 || len(config.RestoredServerKeys) == 0 {
		return errors.New("invalid private recovery reservation configuration")
	}
	activating := command == "stage-recovered-writer" || command == "activate-recovered-authority"
	if activating && (config.RestoredIntentOperator == nil || config.RestoredKratos.Endpoint == "" || config.RestoredKratos.CAPEM == "" ||
		len(config.RestoredKratosKeys) == 0) {
		return errors.New("recovery activation requires separate operator credentials and the restored Kratos endpoint")
	}
	runtimeTLS, err := etcdClientTLS(config.RestoredIntent)
	if err != nil {
		return err
	}
	certificate := sha256.Sum256(runtimeTLS.Certificates[0].Certificate[0])
	target := etcd.RecoveryTarget{Epoch: config.NextEpoch, IntentRoot: config.IntentRoot,
		IntentClusterID: config.RestoredIntentClusterID, IntentServerKeys: config.RestoredServerKeys,
		KratosServerKeys: config.RestoredKratosKeys, WriterCertificateDigest: hex.EncodeToString(certificate[:])}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	maintenance, closeAuthority, err := openRecoveryMaintenance(ctx, config.Recovery)
	if err != nil {
		if command == "activate-recovered-authority" {
			return readCompletedRecovery(ctx, config, target, out)
		}
		return err
	}
	defer closeAuthority()
	objects, err := openReleaseObjects(config.ReleaseObjects)
	if err != nil {
		return err
	}
	if objects != nil {
		defer objects.CloseIdleConnections()
		maintenance = maintenance.WithReleaseObjects(objects)
	}
	if _, err := maintenance.RequireIntentCheckpoint(ctx, config.IntentRoot); err != nil {
		return err
	}
	verifyPeer := etcd.InitialIntentPeerVerifier(etcd.WriterHead{IntentServerKeys: config.RestoredServerKeys})
	verifyCandidate := func(state tls.ConnectionState) error {
		if err := maintenance.VerifyRestoredPeer(state); err != nil {
			return err
		}
		return verifyPeer(state)
	}
	runtimeTLS.VerifyConnection = verifyCandidate
	operator := config.RestoredIntent
	transport := runtimeTLS
	if config.RestoredIntentOperator != nil {
		operator = *config.RestoredIntentOperator
		transport, err = etcdClientTLS(operator)
		if err != nil || operator.Root != config.IntentRoot {
			return errors.New("invalid restored intent operator connection")
		}
		operatorCertificate := sha256.Sum256(transport.Certificates[0].Certificate[0])
		if activating && operatorCertificate == certificate {
			return etcd.ErrRecoveryWriterPermission
		}
		transport.VerifyConnection = verifyCandidate
	}
	restored, err := connectETCD(operator.Endpoints, transport)
	if err != nil {
		return err
	}
	defer restored.Close()
	if activating {
		runtime, err := connectETCD(config.RestoredIntent.Endpoints, runtimeTLS)
		if err != nil {
			return err
		}
		defer runtime.Close()
		if err := etcd.CheckRecoveredRuntimeWriter(ctx, runtime, target.IntentRoot, target.IntentClusterID); err != nil {
			return err
		}
	}
	switch command {
	case "stage-recovered-grant-ledger", "stage-recovered-grant-fences", "prepare-node-takeover", "record-node-takeover", "record-route-takeover", "confirm-node-takeover",
		"stage-recovered-writer", "activate-recovered-authority":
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
	case "prepare-node-takeover", "record-node-takeover", "record-route-takeover", "confirm-node-takeover":
		if err := verify(ctx); err != nil {
			return err
		}
		return runNodeTakeoverOperator(ctx, pending, restored, command, receiptPath, out)
	case "stage-recovered-writer", "activate-recovered-authority":
		verifyActivation := func(ctx context.Context) error {
			if err := checkRestoredKratos(ctx, config); err != nil {
				return err
			}
			return verify(ctx)
		}
		var result etcd.RecoveryActivation
		if command == "stage-recovered-writer" {
			result, err = pending.StageRecoveredWriter(ctx, restored, verifyActivation)
		} else {
			result, err = pending.ActivateRecovery(ctx, restored, verifyActivation)
		}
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

func checkRestoredKratos(ctx context.Context, config recoveryReservationConfig) error {
	roots := x509.NewCertPool()
	verify := etcd.InitialIntentPeerVerifier(etcd.WriterHead{IntentServerKeys: config.RestoredKratosKeys})
	if !roots.AppendCertsFromPEM([]byte(config.RestoredKratos.CAPEM)) ||
		oryauth.CheckProductionPeer(ctx, config.RestoredKratos.Endpoint, roots, verify) != nil {
		return errors.New("restored Kratos TLS identity is unavailable")
	}
	return nil
}

func readCompletedRecovery(ctx context.Context, config recoveryReservationConfig, target etcd.RecoveryTarget, out io.Writer) error {
	active := config.Recovery
	active.Epoch = config.NextEpoch
	store, closeStore, err := openFencedStore(ctx, config.RestoredIntent, active)
	if err != nil {
		return err
	}
	defer closeStore()
	origin, found := store.IdentityOrigin()
	if !found || origin.PrincipalBinding != config.PrincipalBinding || origin.Product.ClusterID != config.ProductClusterID ||
		origin.Kratos.ClusterID != config.KratosClusterID || origin.Kratos.Schema != config.KratosSchema {
		return etcd.ErrIdentityCheckpointMismatch
	}
	if err := checkRestoredKratos(ctx, config); err != nil {
		return err
	}
	result, err := store.ReadCompletedRecovery(ctx, config.Recovery.Epoch, config.RecoveryID, target)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(result)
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
	case "record-route-takeover":
		var proof domain.SignedRouteTakeover
		if readAuthorizeInput(receiptPath, &proof, 256<<10) != nil {
			return domain.ErrNodeRecoveryProof
		}
		return pending.RecordRouteTakeover(ctx, restored, proof)
	case "confirm-node-takeover":
		result, err := pending.ConfirmNodeTakeover(ctx, restored)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(result)
	}
	return domain.ErrNodeRecoveryProof
}
