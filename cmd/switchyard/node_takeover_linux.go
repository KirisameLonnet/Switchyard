//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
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

type nodeTakeoverConfig struct {
	nodeActivationConfig
	NextEpoch          string    `json:"nextEpoch"`
	RestoredIntent     serveETCD `json:"restoredIntent"`
	RestoredServerKeys []string  `json:"restoredIntentServerKeySha256"`
}

func runNodeTakeover(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("node-stage-takeover", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var path, seedPath singleArgument
	flags.Var(&path, "config", "")
	flags.Var(&seedPath, "sign-key", "")
	if flags.Parse(args) != nil || flags.NArg() != 0 || !path.set || !seedPath.set {
		return errors.New("usage: switchyard node-stage-takeover --config FILE --sign-key FILE")
	}
	var cfg nodeTakeoverConfig
	if readAuthorizeInput(path.value, &cfg, 128<<10) != nil || cfg.OperationID == "" || cfg.JournalDir == "" || cfg.NextEpoch == "" ||
		cfg.RestoredIntent.Root == "" || cfg.RestoredIntent.Root != cfg.Authority.Intent.Root {
		return errors.New("invalid private node takeover configuration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	maintenance, closeAuthority, err := openRecoveryMaintenance(ctx, cfg.Authority.Recovery)
	if err != nil {
		return err
	}
	defer closeAuthority()
	scope := domain.NodeRecoveryScope{TenantID: cfg.Lease.TenantID, NodeID: cfg.Lease.NodeID, NamespaceID: cfg.Lease.Namespace}
	readChallenge := func(ctx context.Context) (domain.NodeTakeoverChallenge, error) {
		return maintenance.ReadNodeTakeoverChallenge(ctx, cfg.RestoredIntent.Root, cfg.NextEpoch, scope)
	}
	challenge, err := readChallenge(ctx)
	if err != nil {
		return err
	}
	permit := challenge.Source.Challenge.Permit
	if permit.OperationID != cfg.OperationID || cfg.PlanHash != "" && permit.PlanHash != cfg.PlanHash {
		return domain.ErrNodeRecoveryProof
	}
	transport, err := etcdClientTLS(cfg.RestoredIntent)
	if err != nil {
		return err
	}
	transport.VerifyConnection, err = etcd.TakeoverPeerVerifier(challenge, cfg.RestoredServerKeys)
	if err != nil {
		return err
	}
	restored, err := connectETCD(cfg.RestoredIntent.Endpoints, transport)
	if err != nil {
		return err
	}
	defer restored.Close()
	artifact, err := etcd.ReadTakeoverBlockArtifact(ctx, restored, challenge)
	if err != nil {
		return err
	}
	program, err := compiler.VerifyLinuxBlockArtifact(artifact, scope.TenantID, scope.NodeID, scope.NamespaceID, permit.PlanHash)
	if err != nil {
		return err
	}
	seed, err := readPrivateBootstrapFile(seedPath.value, ed25519.SeedSize)
	if err != nil || len(seed) != ed25519.SeedSize {
		return domain.ErrNodeRecoveryProof
	}
	defer clear(seed)
	key := ed25519.NewKeyFromSeed(seed)
	defer clear(key)
	current := func(ctx context.Context) (domain.NodeTakeoverChallenge, error) {
		check, err := readChallenge(ctx)
		if err != nil || check != challenge {
			return domain.NodeTakeoverChallenge{}, domain.ErrNodeRecoveryProof
		}
		latest, err := etcd.ReadTakeoverBlockArtifact(ctx, restored, challenge)
		if err != nil || !bytes.Equal(latest, artifact) {
			return domain.NodeTakeoverChallenge{}, domain.ErrNodeRecoveryProof
		}
		return check, nil
	}
	proof, err := agent.StageInitialBlockTakeover(ctx, cfg.JournalDir, cfg.NFTPath, cfg.Lease, program, challenge, current, key)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(proof)
}
