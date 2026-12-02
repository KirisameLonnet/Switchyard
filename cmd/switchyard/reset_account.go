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
	usage := errors.New("usage: switchyard reset-account-password --config FILE --identity UUID --operation UUID [--replace-retired UUID]")
	flags := flag.NewFlagSet("reset-account-password", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile, identityArg, operationArg, retiredArg singleArgument
	flags.Var(&configFile, "config", "")
	flags.Var(&identityArg, "identity", "")
	flags.Var(&operationArg, "operation", "")
	flags.Var(&retiredArg, "replace-retired", "")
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
	retired := uuid.Nil
	if retiredArg.set {
		retired, err = uuid.Parse(retiredArg.value)
		if err != nil || retired == uuid.Nil || retired == operation || retired.String() != retiredArg.value {
			return localreset.ErrInvalid
		}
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
	intentTLS, err := etcdClientTLS(config.Intent)
	if err != nil {
		return errors.New("invalid password reset writer credential")
	}
	fence, closeAuthority, err := openPinnedWriter(ctx, config.Recovery, intentTLS.Certificates[0])
	if err != nil {
		return err
	}
	defer closeAuthority()
	provider, err := oryauth.NewNativePasswordRecovery(config.RecoverySocket, config.KratosPublicURL,
		config.BrowserOrigin, roots, fence.IdentityProviderVerifier())
	if err != nil {
		return err
	}
	err = oryauth.CheckProductionPeer(ctx, config.KratosPublicURL, roots, fence.IdentityProviderVerifier())
	if err != nil {
		return errors.New("issued password reset provider identity is unavailable")
	}
	pool, err := pgxpool.New(ctx, config.PostgresDSN)
	if err != nil {
		return errors.New("cannot configure local account database")
	}
	defer pool.Close()
	if err := verifyProductIdentity(ctx, pool, config.PrincipalBinding, fence); err != nil {
		return err
	}
	state, err := postgres.NewBootstrapLedger(pool).ReadBootstrap(ctx)
	if err != nil || !state.Sealed || state.IdentityID == "" || admininit.VerifySealedSocket(config.BootstrapSocket) != nil {
		return errors.New("first administrator initialization or admin socket sealing is incomplete")
	}
	admission := identityAdmission{pool: pool, active: func(ctx context.Context) error {
		return fence.CheckIdentityWriter(ctx, config.Intent.Root)
	}}
	release, err := admission.holdAccessChange(ctx)
	if err != nil {
		return err
	}
	defer release()
	accounts, err := postgres.NewLocalSessions(pool, config.PrincipalBinding, fence.IdentityAuthority())
	if err != nil {
		return err
	}
	if err := localreset.Run(ctx, accounts, provider, operation, identity, retired, key, password); err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, operation)
	return err
}
