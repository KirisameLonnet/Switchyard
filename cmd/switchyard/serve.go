// Control-plane service assembly: serve.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"github.com/jackc/pgx/v5/pgxpool"
	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/grpc/credentials"

	"switchyard/internal/adapters/etcd"
	"switchyard/internal/adapters/postgres"
	"switchyard/internal/auth/admininit"
	"switchyard/internal/auth/authorizer"
	"switchyard/internal/auth/oryauth"
	"switchyard/internal/controller"
	"switchyard/internal/service/currentintent"
	"switchyard/internal/service/preview"
	"switchyard/internal/service/release"
	"switchyard/internal/service/work"
)

// serveConfig is the control-plane assembly configuration. Deployment
// supplies every field; this service adds no defaults it cannot verify.
type serveConfig struct {
	HTTPListen      string        `json:"httpListen"`
	GRPC            serveGRPC     `json:"grpc"`
	TLSCertFile     string        `json:"tlsCertFile"`
	TLSKeyFile      string        `json:"tlsKeyFile"`
	BootstrapSocket string        `json:"bootstrapSocket"`
	ETCD            serveETCD     `json:"etcd"`
	Recovery        serveRecovery `json:"recoveryAuthority"`
	Ory             serveOry      `json:"ory"`
	Postgres        servePG       `json:"postgres"`
}

// serveGRPC lists the per-service strict gRPC listeners. Each service keeps
// its own bounded strict transport, so it is served on its own address.
type serveGRPC struct {
	CurrentIntent string `json:"currentIntent"`
	Release       string `json:"release"`
	Work          string `json:"work"`
	Preview       string `json:"preview"`
}

type serveETCD struct {
	Endpoints []string `json:"endpoints"`
	Root      string   `json:"root"`
	CAPEM     string   `json:"caPem"`
	CertFile  string   `json:"clientCertFile"`
	KeyFile   string   `json:"clientKeyFile"`
}

type serveRecovery struct {
	ETCD        serveETCD `json:"etcd"`
	HeadKey     string    `json:"headKey"`
	ClusterID   uint64    `json:"clusterId"`
	AuthorityID string    `json:"authorityId"`
	Epoch       string    `json:"epoch"`
}

type serveOry struct {
	Whoami           string `json:"whoami"`
	CookieName       string `json:"cookieName"`
	PrincipalBinding string `json:"principalBinding"`
	CAPEM            string `json:"caPem"`
}

type servePG struct {
	DSN string `json:"dsn"`
	Key string `json:"key"`
}

// runServe wires the control-plane services and starts every listener.
func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	configPath := fs.String("config", "", "control-plane assembly configuration file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *configPath == "" {
		return fmt.Errorf("serve requires -config")
	}
	c, err := readServeConfig(*configPath)
	if err != nil {
		return err
	}
	serverTLS, err := tls.LoadX509KeyPair(c.TLSCertFile, c.TLSKeyFile)
	if err != nil {
		return fmt.Errorf("load serve tls key pair: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(c.Ory.CAPEM)) {
		return errors.New("invalid Ory CA")
	}
	authorityTLS, err := etcdClientTLS(c.Recovery.ETCD)
	if err != nil {
		return errors.New("invalid recovery authority TLS configuration")
	}
	authorityClient, err := connectETCD(c.Recovery.ETCD.Endpoints, authorityTLS)
	if err != nil {
		return errors.New("cannot configure recovery authority client")
	}
	defer authorityClient.Close()
	intentTLS, err := etcdClientTLS(c.ETCD)
	if err != nil {
		return errors.New("invalid intent authority TLS configuration")
	}
	bootCtx, bootCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer bootCancel()
	fence, err := etcd.NewWriterFence(bootCtx, authorityClient, c.Recovery.HeadKey, c.Recovery.ClusterID,
		c.Recovery.AuthorityID, c.Recovery.Epoch, intentTLS.Certificates[0])
	if err != nil {
		return fmt.Errorf("recovery authority: %w", err)
	}
	intentTLS.VerifyConnection = fence.VerifyPeer
	client, err := connectETCD(c.ETCD.Endpoints, intentTLS)
	if err != nil {
		return fmt.Errorf("etcd client: %w", err)
	}
	defer client.Close()
	store, err := etcd.NewFencedCommitStore(bootCtx, client, c.ETCD.Root, fence)
	if err != nil {
		return fmt.Errorf("etcd commit store: %w", err)
	}
	pool, err := pgxpool.New(context.Background(), c.Postgres.DSN)
	if err != nil {
		return fmt.Errorf("postgres pool: %w", err)
	}
	defer pool.Close()
	key, err := base64.StdEncoding.DecodeString(c.Postgres.Key)
	if err != nil {
		return fmt.Errorf("postgres key encoding: %w", err)
	}
	if _, err := postgres.NewProduction(pool, key); err != nil {
		return fmt.Errorf("postgres login store: %w", err)
	}
	auth, err := oryauth.NewProduction(c.Ory.Whoami, c.Ory.CookieName, c.Ory.PrincipalBinding, roots)
	if err != nil {
		return fmt.Errorf("ory authenticator: %w", err)
	}
	state, err := postgres.NewBootstrapLedger(pool).ReadBootstrap(context.Background())
	if err != nil || !state.Sealed || state.IdentityID == "" || admininit.VerifySealedSocket(c.BootstrapSocket) != nil {
		return errors.New("first administrator initialization or admin socket sealing is incomplete")
	}
	authz, err := authorizer.New(store)
	if err != nil {
		return fmt.Errorf("authorizer: %w", err)
	}
	commitService, err := controller.NewCommitService(store, authz)
	if err != nil {
		return fmt.Errorf("commit controller: %w", err)
	}
	ciService, err := controller.NewCurrentIntentService(store, authz)
	if err != nil {
		return fmt.Errorf("current intent controller: %w", err)
	}
	workQueryService, err := controller.NewWorkQueryService(store, authz)
	if err != nil {
		return fmt.Errorf("work query controller: %w", err)
	}
	previewController, err := controller.NewPreviewIntentService(ciService)
	if err != nil {
		return fmt.Errorf("preview controller: %w", err)
	}
	releaseService, err := release.New(auth, commitService)
	if err != nil {
		return fmt.Errorf("release service: %w", err)
	}
	currentIntentService, err := currentintent.New(auth, ciService)
	if err != nil {
		return fmt.Errorf("current intent service: %w", err)
	}
	workService, err := work.New(auth, workQueryService)
	if err != nil {
		return fmt.Errorf("work service: %w", err)
	}
	previewService, err := preview.New(auth, previewController)
	if err != nil {
		return fmt.Errorf("preview service: %w", err)
	}

	httpServer := khttp.NewServer(
		khttp.Address(c.HTTPListen),
		khttp.TLSConfig(&tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{serverTLS}}),
	)
	if err := release.RegisterHTTP(httpServer, releaseService); err != nil {
		return fmt.Errorf("register release HTTP: %w", err)
	}
	if err := currentintent.RegisterHTTP(httpServer, currentIntentService); err != nil {
		return fmt.Errorf("register current intent HTTP: %w", err)
	}
	if err := work.RegisterHTTP(httpServer, workService); err != nil {
		return fmt.Errorf("register work HTTP: %w", err)
	}
	previewHandler, err := preview.NewHTTPHandler(strings.TrimSuffix(c.Ory.Whoami, "/"), previewService)
	if err != nil {
		return fmt.Errorf("preview HTTP handler: %w", err)
	}
	httpServer.Handle("/v1/intent:preview", previewHandler)

	serverCreds := credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{serverTLS}})
	releaseGRPC, err := release.NewGRPCServer(releaseService, serverCreds)
	if err != nil {
		return fmt.Errorf("release gRPC server: %w", err)
	}
	currentIntentGRPC, err := currentintent.NewGRPCServer(currentIntentService, serverCreds)
	if err != nil {
		return fmt.Errorf("current intent gRPC server: %w", err)
	}
	workGRPC, err := work.NewGRPCServer(workService, serverCreds)
	if err != nil {
		return fmt.Errorf("work gRPC server: %w", err)
	}
	previewGRPC, err := preview.NewGRPCServer(previewService, serverCreds)
	if err != nil {
		return fmt.Errorf("preview gRPC server: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		if err := httpServer.Start(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "http server: %v\n", err)
		}
	}()
	if err := serveGRPCOn(currentIntentGRPC, c.GRPC.CurrentIntent); err != nil {
		return fmt.Errorf("current intent gRPC: %w", err)
	}
	if err := serveGRPCOn(releaseGRPC, c.GRPC.Release); err != nil {
		return fmt.Errorf("release gRPC: %w", err)
	}
	if err := serveGRPCOn(workGRPC, c.GRPC.Work); err != nil {
		return fmt.Errorf("work gRPC: %w", err)
	}
	if err := serveGRPCOn(previewGRPC, c.GRPC.Preview); err != nil {
		return fmt.Errorf("preview gRPC: %w", err)
	}
	_ = previewHandler
	<-ctx.Done()
	releaseGRPC.GracefulStop()
	currentIntentGRPC.GracefulStop()
	workGRPC.GracefulStop()
	previewGRPC.GracefulStop()
	return httpServer.Stop(ctx)
}

func serveGRPCOn(server grpcServer, address string) error {
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	go func() {
		if err := server.Serve(listener); err != nil {
			fmt.Fprintf(os.Stderr, "grpc server %s: %v\n", address, err)
		}
	}()
	return nil
}

type grpcServer interface {
	Serve(net.Listener) error
	GracefulStop()
}

func readServeConfig(path string) (serveConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return serveConfig{}, fmt.Errorf("read serve config: %w", err)
	}
	var c serveConfig
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return serveConfig{}, fmt.Errorf("decode serve config: %w", err)
	}
	if strings.TrimSpace(c.HTTPListen) == "" || c.GRPC.CurrentIntent == "" || c.GRPC.Release == "" || c.GRPC.Work == "" || c.GRPC.Preview == "" ||
		c.TLSCertFile == "" || c.TLSKeyFile == "" || c.BootstrapSocket == "" ||
		c.ETCD.Root == "" || len(c.ETCD.Endpoints) == 0 || c.ETCD.CAPEM == "" ||
		c.Ory.Whoami == "" || c.Ory.CookieName == "" || c.Ory.PrincipalBinding == "" || c.Ory.CAPEM == "" ||
		c.Recovery.HeadKey == "" || c.Recovery.ClusterID == 0 || c.Recovery.AuthorityID == "" || c.Recovery.Epoch == "" ||
		c.Postgres.DSN == "" || c.Postgres.Key == "" {
		return serveConfig{}, errors.New("serve config incomplete")
	}
	return c, nil
}

func etcdClientTLS(config serveETCD) (*tls.Config, error) {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(config.CAPEM)) {
		return nil, errors.New("invalid etcd CA")
	}
	certificate, err := tls.LoadX509KeyPair(config.CertFile, config.KeyFile)
	if err != nil {
		return nil, errors.New("invalid etcd mTLS key pair")
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, Certificates: []tls.Certificate{certificate}}, nil
}

func connectETCD(endpoints []string, transport *tls.Config) (*clientv3.Client, error) {
	if len(endpoints) == 0 {
		return nil, errors.New("etcd endpoints are required")
	}
	for _, endpoint := range endpoints {
		u, err := url.Parse(endpoint)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.Port() == "" || u.User != nil ||
			u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
			return nil, errors.New("invalid HTTPS etcd endpoint")
		}
	}
	return clientv3.New(clientv3.Config{
		Endpoints: endpoints, DialTimeout: 3 * time.Second, TLS: transport,
	})
}
