package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"time"
)

func runRegisterObjectLibrarySources(args []string) error {
	usage := errors.New("usage: switchyard register-object-library-sources --config FILE --sources FILE")
	flags := flag.NewFlagSet("register-object-library-sources", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile, sourcesFile singleArgument
	flags.Var(&configFile, "config", "")
	flags.Var(&sourcesFile, "sources", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !configFile.set || !sourcesFile.set {
		return usage
	}
	var config blockAuthorityConfig
	if readAuthorizeInput(configFile.value, &config, 128<<10) != nil || config.Intent.Root == "" {
		return errors.New("invalid private authority configuration")
	}
	raw, err := readPrivateBootstrapFile(sourcesFile.value, 256<<10)
	if err != nil {
		return errors.New("invalid private object library sources file")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	store, closeStore, err := openFencedStore(ctx, config.Intent, config.Recovery)
	if err != nil {
		return err
	}
	defer closeStore()
	return store.RegisterObjectLibrarySources(ctx, raw)
}
