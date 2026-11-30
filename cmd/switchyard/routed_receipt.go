package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"

	"switchyard/internal/adapters/etcd"
	"switchyard/internal/domain"
)

func readRoutedSigningKey(ctx context.Context, authority *etcd.NodeBlockAuthority, scope domain.NodeRecoveryScope, path string) (ed25519.PrivateKey, error) {
	signer, err := authority.RoutedReceiptSigner(ctx, scope)
	if err != nil {
		return nil, err
	}
	key, err := readLocalRoutedSigningKey(path)
	if err != nil {
		return nil, err
	}
	if base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)) != signer.PublicKey {
		clear(key)
		return nil, domain.ErrRoutedReceipt
	}
	return key, nil
}

func readLocalRoutedSigningKey(path string) (ed25519.PrivateKey, error) {
	seed, err := readPrivateBootstrapFile(path, ed25519.SeedSize)
	defer clear(seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, domain.ErrRoutedReceipt
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func runRecordRoutedReceipt(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("record-routed-receipt", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile, receiptFile singleArgument
	flags.Var(&configFile, "config", "")
	flags.Var(&receiptFile, "receipt", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !configFile.set || !receiptFile.set {
		return errors.New("usage: switchyard record-routed-receipt --config FILE --receipt FILE")
	}
	var config blockAuthorityConfig
	var receipt domain.SignedRoutedInstallation
	if readAuthorizeInput(configFile.value, &config, 128<<10) != nil ||
		readAuthorizeInput(receiptFile.value, &receipt, 16<<10) != nil || config.Intent.Root == "" {
		return errors.New("invalid private routed receipt input")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	store, closeStore, err := openFencedStore(ctx, config.Intent, config.Recovery)
	if err != nil {
		return err
	}
	defer closeStore()
	if err := store.RecordRoutedInstallation(ctx, receipt); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(receipt)
}

func runRecordOPNsenseReceipt(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("record-opnsense-receipt", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile, receiptFile singleArgument
	flags.Var(&configFile, "config", "")
	flags.Var(&receiptFile, "receipt", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !configFile.set || !receiptFile.set {
		return errors.New("usage: switchyard record-opnsense-receipt --config FILE --receipt FILE")
	}
	var config blockAuthorityConfig
	var receipt domain.SignedOPNsenseInstallation
	if readAuthorizeInput(configFile.value, &config, 128<<10) != nil ||
		readAuthorizeInput(receiptFile.value, &receipt, 16<<10) != nil || config.Intent.Root == "" {
		return errors.New("invalid private OPNsense receipt input")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	store, closeStore, err := openFencedStore(ctx, config.Intent, config.Recovery)
	if err != nil {
		return err
	}
	defer closeStore()
	if err := store.RecordOPNsenseInstallation(ctx, receipt); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(receipt)
}

func runRecordOPNsenseReadiness(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("record-opnsense-readiness", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile, observationFile singleArgument
	flags.Var(&configFile, "config", "")
	flags.Var(&observationFile, "observation", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !configFile.set || !observationFile.set {
		return errors.New("usage: switchyard record-opnsense-readiness --config FILE --observation FILE")
	}
	var config blockAuthorityConfig
	var value domain.SignedOPNsenseReadiness
	if readAuthorizeInput(configFile.value, &config, 128<<10) != nil ||
		readAuthorizeInput(observationFile.value, &value, 16<<10) != nil || config.Intent.Root == "" {
		return errors.New("invalid private OPNsense readiness input")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	store, closeStore, err := openFencedStore(ctx, config.Intent, config.Recovery)
	if err != nil {
		return err
	}
	defer closeStore()
	if err := store.RecordOPNsenseReadiness(ctx, value); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(value)
}
