package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net/netip"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"switchyard/internal/adapters/etcd"
	"switchyard/internal/adapters/postgres"
	"switchyard/internal/auth/grantadmin"
	"switchyard/internal/domain"
)

type identityCheckpointConfig struct {
	Recovery         serveRecovery `json:"recoveryAuthority"`
	IntentRoot       string        `json:"intentRoot"`
	PrincipalBinding string        `json:"principalBinding"`
	ProductDSN       string        `json:"productPostgresDSN"`
	KratosDSN        string        `json:"kratosPostgresDSN"`
	KratosSchema     string        `json:"kratosSchema"`
	ProductClusterID string        `json:"productPostgresClusterId"`
	KratosClusterID  string        `json:"kratosPostgresClusterId"`
}

func (c identityCheckpointConfig) valid() bool {
	return c.IntentRoot != "" && c.PrincipalBinding != "" && c.ProductDSN != "" && c.KratosDSN != "" &&
		c.KratosSchema != "" && c.ProductClusterID != "" && c.KratosClusterID != ""
}

func runIdentityCheckpoint(command string, args []string, out io.Writer) error {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var file singleArgument
	flags.Var(&file, "config", "")
	if err := flags.Parse(args); err != nil || !file.set || flags.NArg() != 0 {
		return errors.New("usage: switchyard " + command + " --config FILE")
	}
	var config identityCheckpointConfig
	if readAuthorizeInput(file.value, &config, 128<<10) != nil || !config.valid() {
		return errors.New("invalid private identity checkpoint configuration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	maintenance, closeAuthority, err := openRecoveryMaintenance(ctx, config.Recovery)
	if err != nil {
		return err
	}
	defer closeAuthority()
	if _, err := maintenance.RequireIntentCheckpoint(ctx, config.IntentRoot); err != nil {
		return err
	}
	identity, err := readRecoveryIdentity(ctx, config)
	if err != nil {
		return err
	}
	var checkpoint etcd.IdentityCheckpoint
	if command == "audit-identity-restore" {
		checkpoint, err = maintenance.CompareIdentityCheckpoint(ctx, config.IntentRoot, identity)
	} else {
		checkpoint, err = maintenance.CaptureIdentityCheckpoint(ctx, config.IntentRoot, identity)
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(checkpoint)
}

func readRecoveryIdentity(ctx context.Context, config identityCheckpointConfig) (domain.IdentitySnapshot, error) {
	identity, _, err := readRecoveryIdentityState(ctx, config, false)
	return identity, err
}

func readRecoveryIdentityState(ctx context.Context, config identityCheckpointConfig, withGrants bool) (domain.IdentitySnapshot, []grantadmin.RecoveredTenant, error) {
	empty := domain.IdentitySnapshot{}
	product, err := openRecoveryIdentityPool(ctx, config.ProductDSN)
	if err != nil {
		return empty, nil, err
	}
	defer product.Close()
	kratos, err := openRecoveryIdentityPool(ctx, config.KratosDSN)
	if err != nil {
		return empty, nil, err
	}
	defer kratos.Close()
	var identity domain.IdentitySnapshot
	var grants []grantadmin.RecoveredTenant
	if withGrants {
		identity, grants, err = postgres.ReadIdentitySnapshotAndGrants(ctx, product, kratos, config.PrincipalBinding, config.KratosSchema)
	} else {
		identity, err = postgres.ReadIdentitySnapshot(ctx, product, kratos, config.PrincipalBinding, config.KratosSchema)
	}
	if err != nil {
		return empty, nil, err
	}
	if identity.Product.ClusterID != config.ProductClusterID || identity.Kratos.ClusterID != config.KratosClusterID {
		return empty, nil, etcd.ErrIdentityCheckpointMismatch
	}
	return identity, grants, nil
}

func openRecoveryIdentityPool(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	config, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, postgres.ErrIdentitySnapshot
	}
	if !verifiedIdentityDatabaseEndpoint(config.ConnConfig.Host, config.ConnConfig.TLSConfig) {
		return nil, postgres.ErrIdentitySnapshot
	}
	for _, fallback := range config.ConnConfig.Fallbacks {
		if fallback == nil || !verifiedIdentityDatabaseEndpoint(fallback.Host, fallback.TLSConfig) {
			return nil, postgres.ErrIdentitySnapshot
		}
	}
	config.MaxConns, config.MinConns = 4, 0
	return pgxpool.NewWithConfig(ctx, config)
}

func verifiedIdentityDatabaseEndpoint(host string, transport *tls.Config) bool {
	if strings.HasPrefix(host, "/") {
		return true
	}
	if address, err := netip.ParseAddr(host); err == nil && address.Unmap().IsLoopback() {
		return true
	}
	return transport != nil && !transport.InsecureSkipVerify && transport.ServerName != ""
}
