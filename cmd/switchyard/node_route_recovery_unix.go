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

	"switchyard/internal/agent"
	"switchyard/internal/domain"
)

type nodeRouteRecoveryLocal struct {
	authority  blockAuthorityConfig
	scope      domain.NodeRecoveryScope
	recoveryID string
	inspect    func(context.Context, domain.RouteRecoveryChallenge, []byte, ed25519.PrivateKey, agent.RouteRecoveryReader) (domain.SignedRouteRecovery, error)
}

func runNodeRouteRecovery(command string, args []string, out io.Writer) error {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var file, seed, projection, management singleArgument
	flags.Var(&file, "config", "")
	flags.Var(&seed, "sign-key", "")
	flags.Var(&projection, "projection", "")
	if command == "node-opnsense-inspect-recovery" {
		flags.Var(&management, "management", "")
	}
	if flags.Parse(args) != nil || flags.NArg() != 0 || !file.set || !seed.set || !projection.set ||
		command == "node-opnsense-inspect-recovery" && !management.set {
		return errors.New("usage: switchyard " + command + " --config FILE --sign-key FILE --projection FILE [--management FILE]")
	}
	local, err := loadNodeRouteRecovery(command, file.value, management.value)
	if err != nil || local.recoveryID == "" || local.authority.Intent.Root == "" || local.inspect == nil {
		return domain.ErrNodeRecoveryProof
	}
	raw, err := readCompiledPlan(projection.value)
	if err != nil {
		return err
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
	read := func(ctx context.Context) (domain.RouteRecoveryChallenge, error) {
		return maintenance.ReadRouteRecoveryChallenge(ctx, local.authority.Intent.Root, local.recoveryID, local.scope)
	}
	challenge, err := read(ctx)
	if err != nil {
		return err
	}
	proof, err := local.inspect(ctx, challenge, raw, key, read)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(proof)
}
