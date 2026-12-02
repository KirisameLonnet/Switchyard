package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"switchyard/internal/adapters/postgres"
	"switchyard/internal/auth/admininit"
	"switchyard/internal/auth/grantadmin"
)

type authorizeConfig struct {
	Intent          serveETCD     `json:"etcd"`
	Recovery        serveRecovery `json:"recoveryAuthority"`
	PostgresDSN     string        `json:"postgresDSN"`
	BootstrapSocket string        `json:"bootstrapSocket"`
}

// runAuthorize replaces one tenant's exact-grant snapshot using the private
// administration credentials selected by the operator configuration.
func runAuthorize(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("authorize", flag.ContinueOnError)
	configFile := flags.String("config", "", "private operator configuration file")
	changeFile := flags.String("change", "", "private grant change file")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *configFile == "" || *changeFile == "" {
		return errors.New("usage: switchyard authorize --config FILE --change FILE")
	}
	var config authorizeConfig
	if err := readAuthorizeInput(*configFile, &config, 128<<10); err != nil || config.PostgresDSN == "" ||
		config.BootstrapSocket == "" || config.Intent.Root == "" {
		return errors.New("invalid authorization configuration")
	}
	var change grantadmin.Change
	if err := readAuthorizeInput(*changeFile, &change, 1<<20); err != nil {
		return grantadmin.ErrInvalid
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, config.PostgresDSN)
	if err != nil {
		return errors.New("cannot configure authorization database")
	}
	defer pool.Close()
	state, err := postgres.NewBootstrapLedger(pool).ReadBootstrap(ctx)
	if err != nil || !state.Sealed || state.IdentityID == "" || admininit.VerifySealedSocket(config.BootstrapSocket) != nil {
		return errors.New("first administrator initialization or admin socket sealing is incomplete")
	}
	store, closeStore, err := openFencedStore(ctx, config.Intent, config.Recovery)
	if err != nil {
		return err
	}
	defer closeStore()
	if err := verifyProductIdentity(ctx, pool, "", store); err != nil {
		return err
	}
	admission := identityAdmission{pool: pool, active: store.CheckIdentityWriter}
	release, err := admission.holdAccessChange(ctx)
	if err != nil {
		return err
	}
	defer release()
	ledger, err := postgres.NewGrantLedger(pool)
	if err != nil {
		return err
	}
	publisher, err := grantadmin.New(ledger, store, config.Recovery.Epoch)
	if err != nil {
		return err
	}
	snapshot, err := publisher.Publish(ctx, change)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(snapshot)
}

func readAuthorizeInput(path string, target any, max int64) error {
	raw, err := readPrivateBootstrapFile(path, max)
	if err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(target) != nil || decoder.Decode(new(any)) != io.EOF {
		return grantadmin.ErrInvalid
	}
	return nil
}
