package main

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"switchyard/internal/adapters/postgres"
	"switchyard/internal/auth/admininit"
	"switchyard/internal/auth/localreset"
	"switchyard/internal/auth/oryauth"
)

type resetAccountConfig struct {
	accountOperatorConfig
	ResetKeyFile    string `json:"resetKeyFile"`
	RecoverySocket  string `json:"recoverySocket"`
	KratosPublicURL string `json:"kratosPublicURL"`
	KratosCAPEM     string `json:"kratosCAPEM"`
	BrowserOrigin   string `json:"browserOrigin"`
}

func runResetAccount(args []string, stdin *os.File, out io.Writer) error {
	usage := errors.New("usage: switchyard reset-account-password --config FILE --identity UUID --operation UUID")
	flags := flag.NewFlagSet("reset-account-password", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile, identityArg, operationArg singleArgument
	flags.Var(&configFile, "config", "")
	flags.Var(&identityArg, "identity", "")
	flags.Var(&operationArg, "operation", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !configFile.set || !identityArg.set || !operationArg.set {
		return usage
	}
	identity, err := uuid.Parse(identityArg.value)
	if err != nil || identity == uuid.Nil || identity.String() != identityArg.value {
		return localreset.ErrInvalid
	}
	operation, err := uuid.Parse(operationArg.value)
	if err != nil || operation == uuid.Nil || operation.String() != operationArg.value {
		return localreset.ErrInvalid
	}

	var config resetAccountConfig
	if err := readAuthorizeInput(configFile.value, &config, 128<<10); err != nil || config.PostgresDSN == "" ||
		config.Intent.Root == "" || config.BootstrapSocket == "" || config.PrincipalBinding == "" || config.RecoverySocket == config.BootstrapSocket {
		return errors.New("invalid local password reset configuration")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(config.KratosCAPEM)) {
		return errors.New("invalid password reset provider trust bundle")
	}
	key, err := readPrivateBootstrapFile(config.ResetKeyFile, 32)
	if err != nil || len(key) != 32 {
		clear(key)
		return errors.New("invalid private password reset key")
	}
	defer clear(key)
	password, err := readBootstrapPassword(stdin)
	if err != nil {
		return err
	}
	defer clear(password)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	store, closeStore, err := openFencedStore(ctx, config.Intent, config.Recovery)
	if err != nil {
		return err
	}
	defer closeStore()
	provider, err := oryauth.NewNativePasswordRecovery(config.RecoverySocket, config.KratosPublicURL,
		config.BrowserOrigin, roots, store.IdentityProviderVerifier())
	if err != nil {
		return err
	}
	err = oryauth.CheckProductionPeer(ctx, config.KratosPublicURL, roots, store.IdentityProviderVerifier())
	if err != nil {
		return errors.New("issued password reset provider identity is unavailable")
	}
	pool, err := pgxpool.New(ctx, config.PostgresDSN)
	if err != nil {
		return errors.New("cannot configure local account database")
	}
	defer pool.Close()
	if err := verifyProductIdentity(ctx, pool, config.PrincipalBinding, store); err != nil {
		return err
	}
	state, err := postgres.NewBootstrapLedger(pool).ReadBootstrap(ctx)
	if err != nil || !state.Sealed || state.IdentityID == "" || admininit.VerifySealedSocket(config.BootstrapSocket) != nil {
		return errors.New("first administrator initialization or admin socket sealing is incomplete")
	}
	admission := identityAdmission{pool: pool, active: store.CheckIdentityWriter}
	release, err := admission.hold(ctx)
	if err != nil {
		return err
	}
	defer release()
	accounts, err := postgres.NewLocalSessions(pool, config.PrincipalBinding, store.IdentityAuthority())
	if err != nil {
		return err
	}
	if err := localreset.Run(ctx, accounts, provider, operation, identity, key, password); err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, operation)
	return err
}
