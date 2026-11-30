//go:build linux || freebsd

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"

	"switchyard/internal/adapters/etcd"
	"switchyard/internal/agent"
	"switchyard/internal/domain"
)

type nodeRouteTakeoverParameters struct {
	NextEpoch          string    `json:"nextEpoch"`
	RestoredIntent     serveETCD `json:"restoredIntent"`
	RestoredServerKeys []string  `json:"restoredIntentServerKeySha256"`
	RecoveryID         string    `json:"recoveryId,omitempty"`
}

type nodeRouteTakeoverLocal struct {
	authority blockAuthorityConfig
	scope     domain.NodeRecoveryScope
	params    nodeRouteTakeoverParameters
	stage     func(context.Context, domain.RouteTakeoverChallenge, ed25519.PrivateKey, agent.RouteTakeoverReader) (domain.SignedRouteTakeover, error)
}

func runNodeRouteTakeover(command string, args []string, out io.Writer) error {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var file, seed, management singleArgument
	flags.Var(&file, "config", "")
	flags.Var(&seed, "sign-key", "")
	if command == "node-opnsense-stage-takeover" {
		flags.Var(&management, "management", "")
	}
	if flags.Parse(args) != nil || flags.NArg() != 0 || !file.set || !seed.set || command == "node-opnsense-stage-takeover" && !management.set {
		return errors.New("usage: switchyard " + command + " --config FILE --sign-key FILE [--management FILE]")
	}
	local, err := loadNodeRouteTakeover(command, file.value, management.value)
	if err != nil || local.params.NextEpoch == "" || local.params.RestoredIntent.Root == "" ||
		local.params.RestoredIntent.Root != local.authority.Intent.Root || local.stage == nil {
		return domain.ErrNodeRecoveryProof
	}
	key, err := readLocalRoutedSigningKey(seed.value)
	if err != nil {
		return err
	}
	defer clear(key)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	maintenance, closeAuthority, err := openRecoveryMaintenance(ctx, local.authority.Recovery)
	if err != nil {
		return err
	}
	defer closeAuthority()
	challenge, err := maintenance.ReadRouteTakeoverChallenge(ctx, local.authority.Intent.Root, local.params.NextEpoch, local.scope)
	if err != nil || local.params.RecoveryID != "" && local.params.RecoveryID != challenge.Source.Measurement.Challenge.RecoveryID {
		return domain.ErrNodeRecoveryProof
	}
	transport, err := etcdClientTLS(local.params.RestoredIntent)
	if err != nil {
		return err
	}
	transport.VerifyConnection, err = etcd.RouteTakeoverPeerVerifier(challenge, local.params.RestoredServerKeys)
	if err != nil {
		return err
	}
	restored, err := connectETCD(local.params.RestoredIntent.Endpoints, transport)
	if err != nil {
		return err
	}
	defer restored.Close()
	read := func(ctx context.Context) (domain.RouteTakeoverChallenge, []byte, error) {
		current, err := maintenance.ReadRouteTakeoverChallenge(ctx, local.authority.Intent.Root, local.params.NextEpoch, local.scope)
		if err != nil || !current.Equal(challenge) {
			return domain.RouteTakeoverChallenge{}, nil, domain.ErrNodeRecoveryProof
		}
		projection, err := maintenance.ReadRouteTakeoverProjection(ctx, restored, current)
		return current, projection, err
	}
	proof, err := local.stage(ctx, challenge, key, read)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(proof)
}
