package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"time"
)

func runRegisterCompilationInputs(args []string) error {
	usage := errors.New("usage: switchyard register-compilation-inputs --config FILE --inputs FILE")
	flags := flag.NewFlagSet("register-compilation-inputs", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile, inputsFile singleArgument
	flags.Var(&configFile, "config", "")
	flags.Var(&inputsFile, "inputs", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !configFile.set || !inputsFile.set {
		return usage
	}
	var config blockAuthorityConfig
	if readAuthorizeInput(configFile.value, &config, 128<<10) != nil || config.Intent.Root == "" {
		return errors.New("invalid private authority configuration")
	}
	raw, err := readPrivateBootstrapFile(inputsFile.value, 256<<10)
	if err != nil {
		return errors.New("invalid private compilation input file")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	store, closeStore, err := openFencedStore(ctx, config.Intent, config.Recovery)
	if err != nil {
		return err
	}
	defer closeStore()
	return store.RegisterCompilationInputs(ctx, raw)
}
