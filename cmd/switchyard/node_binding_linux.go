//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"

	"switchyard/internal/agent"
	"switchyard/internal/domain"
	"switchyard/internal/platform/linuxnft"
)

type nodeBindingConfig struct {
	Authority  blockAuthorityConfig         `json:"authority"`
	Permit     domain.RoleBindingPlanPermit `json:"permit"`
	Lease      linuxnft.BlockLease          `json:"lease"`
	NFTPath    string                       `json:"nftPath"`
	JournalDir string                       `json:"journalDir"`
}

func runNodeBindingApply(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("node-binding-apply", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile, signKey singleArgument
	flags.Var(&configFile, "config", "")
	flags.Var(&signKey, "sign-key", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !configFile.set || !signKey.set {
		return errors.New("usage: switchyard node-binding-apply --config FILE --sign-key FILE")
	}
	var config nodeBindingConfig
	if readAuthorizeInput(configFile.value, &config, 128<<10) != nil || !config.Permit.Valid() || config.Authority.Intent.Root == "" {
		return errors.New("invalid private role binding node configuration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	authority, client, closeAuthority, err := openActiveNodeAuthority(ctx, config.Authority)
	if err != nil {
		return err
	}
	defer closeAuthority()
	signer, err := authority.RoutedReceiptSigner(ctx, config.Permit.RecoveryScope())
	if err != nil {
		return err
	}
	key, err := readRoutedSigningKey(ctx, authority, config.Permit.RecoveryScope(), signKey.value)
	if err != nil {
		return err
	}
	defer clear(key)
	authorize := func(ctx context.Context) (domain.RoleBindingAssignment, error) {
		return authority.ReadRoleBindingPlan(ctx, client, config.Authority.Intent.Root, config.Permit)
	}
	result, err := agent.ApplyRoleBinding(ctx, config.JournalDir, config.NFTPath, config.Lease, config.Authority.Recovery.AuthorityID, signer, key, authorize)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(result)
}
