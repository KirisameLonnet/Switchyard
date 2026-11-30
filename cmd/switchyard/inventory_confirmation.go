package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"

	"switchyard/internal/adapters/etcd"
	"switchyard/internal/domain"
)

func runInventoryInterfaceIdentity(command string, args []string, out io.Writer) error {
	if command != "confirm-interface-identity" && command != "inspect-interface-identity" {
		return errors.New("invalid interface identity command")
	}
	inputFlag := "request"
	if command == "inspect-interface-identity" {
		inputFlag = "reference"
	}
	usage := errors.New("usage: switchyard " + command + " --config PRIVATE_FILE --" + inputFlag + " PRIVATE_FILE")
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile, inputFile singleArgument
	flags.Var(&configFile, "config", "")
	flags.Var(&inputFile, inputFlag, "")
	if flags.Parse(args) != nil || flags.NArg() != 0 || !configFile.set || !inputFile.set {
		return usage
	}
	var config blockAuthorityConfig
	if readAuthorizeInput(configFile.value, &config, 128<<10) != nil || config.Intent.Root == "" {
		return errors.New("invalid private authority configuration")
	}
	var raw []byte
	var ref domain.InventoryInterfaceReference
	if command == "confirm-interface-identity" {
		var err error
		raw, err = readPrivateBootstrapFile(inputFile.value, etcd.MaxInventoryConfirmationRecord)
		if err != nil {
			return errors.New("invalid private interface identity input")
		}
	} else if readAuthorizeInput(inputFile.value, &ref, etcd.MaxInventoryConfirmationRecord) != nil || !ref.Valid() {
		return errors.New("invalid private interface reference")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	store, closeStore, err := openFencedStore(ctx, config.Intent, config.Recovery)
	if err != nil {
		return err
	}
	defer closeStore()
	if command == "confirm-interface-identity" {
		record, err := store.ConfirmInventoryInterface(ctx, raw)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(record)
	}
	view, err := store.LookupOperatorInventoryInterfaceIdentity(ctx, ref)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(view)
}
