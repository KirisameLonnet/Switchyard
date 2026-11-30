package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"

	"switchyard/internal/domain"
)

func runRecordBindingReceipt(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("record-binding-receipt", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile, receiptFile singleArgument
	flags.Var(&configFile, "config", "")
	flags.Var(&receiptFile, "receipt", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !configFile.set || !receiptFile.set {
		return errors.New("usage: switchyard record-binding-receipt --config FILE --receipt FILE")
	}
	var config blockAuthorityConfig
	var receipt domain.SignedRoleBindingInstallation
	if readAuthorizeInput(configFile.value, &config, 128<<10) != nil || readAuthorizeInput(receiptFile.value, &receipt, 16<<10) != nil || config.Intent.Root == "" {
		return errors.New("invalid private role binding receipt input")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	store, closeStore, err := openFencedStore(ctx, config.Intent, config.Recovery)
	if err != nil {
		return err
	}
	defer closeStore()
	if err := store.RecordRoleBindingInstallation(ctx, receipt); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(receipt)
}
