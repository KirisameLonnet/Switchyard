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
	Intent           serveETCD     `json:"etcd"`
	Recovery         serveRecovery `json:"recoveryAuthority"`
	PostgresDSN      string        `json:"postgresDSN"`
	BootstrapSocket  string        `json:"bootstrapSocket"`
	PrincipalBinding string        `json:"principalBinding"`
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
	if err := readAuthorizeInput(configFile.value, &config, 128<<10); err != nil || config.PostgresDSN == "" || config.Intent.Root == "" ||
		config.BootstrapSocket == "" || config.PrincipalBinding == "" {
		return errors.New("invalid local account operator configuration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	intentTLS, err := etcdClientTLS(config.Intent)
	if err != nil {
		return errors.New("invalid identity writer credential")
	}
	fence, closeAuthority, err := openPinnedWriter(ctx, config.Recovery, intentTLS.Certificates[0])
	if err != nil {
		return err
	}
	defer closeAuthority()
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
	accounts, err := postgres.NewLocalSessions(pool, config.PrincipalBinding, fence.IdentityAuthority())
	if err != nil {
		return err
	}
	admission := identityAdmission{pool: pool, active: func(ctx context.Context) error {
		return fence.CheckIdentityWriter(ctx, config.Intent.Root)
	}}
	release, err := admission.holdAccessChange(ctx)
	if err != nil {
		return err
	}
	defer release()
	return accounts.Disable(ctx, identity.value)
}
