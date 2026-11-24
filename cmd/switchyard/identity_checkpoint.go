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

func runIdentityCheckpoint(command string, args []string, out io.Writer) error {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var file singleArgument
	flags.Var(&file, "config", "")
	if err := flags.Parse(args); err != nil || !file.set || flags.NArg() != 0 {
		return errors.New("usage: switchyard " + command + " --config FILE")
	}
	var config identityCheckpointConfig
	if readAuthorizeInput(file.value, &config, 128<<10) != nil || config.IntentRoot == "" || config.PrincipalBinding == "" ||
		config.ProductDSN == "" || config.KratosDSN == "" || config.KratosSchema == "" ||
		config.ProductClusterID == "" || config.KratosClusterID == "" {
		return errors.New("invalid private identity checkpoint configuration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	recoveryTLS, err := etcdClientTLS(config.Recovery.ETCD)
	if err != nil {
		return err
	}
	client, err := connectETCD(config.Recovery.ETCD.Endpoints, recoveryTLS)
	if err != nil {
		return err
	}
	defer client.Close()
	maintenance, err := etcd.LoadWriterMaintenance(ctx, client, config.Recovery.HeadKey, config.Recovery.ClusterID,
		config.Recovery.AuthorityID, config.Recovery.Epoch)
	if err != nil {
		return err
	}
	if _, err := maintenance.RequireIntentCheckpoint(ctx, config.IntentRoot); err != nil {
		return err
	}
	product, err := openIdentityReadPool(ctx, config.ProductDSN)
	if err != nil {
		return err
	}
	defer product.Close()
	kratos, err := openIdentityReadPool(ctx, config.KratosDSN)
	if err != nil {
		return err
	}
	defer kratos.Close()
	identity, err := postgres.ReadIdentitySnapshot(ctx, product, kratos, config.PrincipalBinding, config.KratosSchema)
	if err != nil {
		return err
	}
	if identity.Product.ClusterID != config.ProductClusterID || identity.Kratos.ClusterID != config.KratosClusterID {
		return etcd.ErrIdentityCheckpointMismatch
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

func openIdentityReadPool(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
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
