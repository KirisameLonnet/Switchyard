package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"switchyard/internal/adapters/postgres"
	"switchyard/internal/auth/admininit"
)

type accountOperatorConfig struct {
	PostgresDSN      string `json:"postgresDSN"`
	BootstrapSocket  string `json:"bootstrapSocket"`
	PrincipalBinding string `json:"principalBinding"`
}

func runDisableAccount(args []string) error {
	usage := errors.New("usage: switchyard disable-account --config FILE --identity UUID")
	flags := flag.NewFlagSet("disable-account", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile, identity singleArgument
	flags.Var(&configFile, "config", "")
	flags.Var(&identity, "identity", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !configFile.set || !identity.set {
		return usage
	}
	var config accountOperatorConfig
	if err := readAuthorizeInput(configFile.value, &config, 16<<10); err != nil || config.PostgresDSN == "" ||
		config.BootstrapSocket == "" || config.PrincipalBinding == "" {
		return errors.New("invalid local account operator configuration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, config.PostgresDSN)
	if err != nil {
		return errors.New("cannot configure local account database")
	}
	defer pool.Close()
	state, err := postgres.NewBootstrapLedger(pool).ReadBootstrap(ctx)
	if err != nil || !state.Sealed || state.IdentityID == "" || admininit.VerifySealedSocket(config.BootstrapSocket) != nil {
		return errors.New("first administrator initialization or admin socket sealing is incomplete")
	}
	accounts, err := postgres.NewLocalSessions(pool, config.PrincipalBinding)
	if err != nil {
		return err
	}
	return accounts.Disable(ctx, identity.value)
}
