package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"time"

	"switchyard/internal/domain"
)

type blockAuthorityConfig struct {
	Intent   serveETCD     `json:"etcd"`
	Recovery serveRecovery `json:"recoveryAuthority"`
}

func runAuthorizeBlock(args []string) error {
	usage := errors.New("usage: switchyard authorize-block --config FILE --permit FILE")
	flags := flag.NewFlagSet("authorize-block", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile, permitFile singleArgument
	flags.Var(&configFile, "config", "")
	flags.Var(&permitFile, "permit", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !configFile.set || !permitFile.set {
		return usage
	}
	var config blockAuthorityConfig
	var permit domain.InitialBlockPermit
	if readAuthorizeInput(configFile.value, &config, 128<<10) != nil ||
		readAuthorizeInput(permitFile.value, &permit, 16<<10) != nil || config.Intent.Root == "" {
		return errors.New("invalid private node authorization input")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	store, closeStore, err := openFencedStore(ctx, config.Intent, config.Recovery)
	if err != nil {
		return err
	}
	defer closeStore()
	return store.IssueInitialBlockPermit(ctx, permit)
}
