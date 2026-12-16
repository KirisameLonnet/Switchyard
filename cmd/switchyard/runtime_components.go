package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"switchyard/internal/adapters/etcd"
	"switchyard/internal/compileworker"
)

type serveComponent string

const (
	componentAll         serveComponent = "all"
	componentAPI         serveComponent = "api"
	componentCompiler    serveComponent = "compiler"
	componentCoordinator serveComponent = "coordinator"
)

type serveCompiler struct {
	Endpoint    string `json:"endpoint,omitempty"`
	Listen      string `json:"listen,omitempty"`
	CAPEM       string `json:"caPem,omitempty"`
	ClientCAPEM string `json:"clientCaPem,omitempty"`
	TLSCertFile string `json:"tlsCertFile"`
	TLSKeyFile  string `json:"tlsKeyFile"`
	Concurrency int    `json:"concurrency,omitempty"`
}

func (c serveCompiler) client() (*compileworker.Remote, error) {
	if c.Listen != "" || c.ClientCAPEM != "" || c.Concurrency != 0 {
		return nil, errors.New("invalid compiler client configuration")
	}
	trust, err := etcdClientTLS(serveETCD{CAPEM: c.CAPEM, CertFile: c.TLSCertFile, KeyFile: c.TLSKeyFile})
	if err != nil {
		return nil, errors.New("invalid compiler client TLS configuration")
	}
	return compileworker.NewRemote(c.Endpoint, trust)
}

func serveCompilerWorker(c serveConfig) error {
	config := c.Compiler
	if config == nil || config.Listen == "" || config.Endpoint != "" || config.CAPEM != "" ||
		config.Concurrency < 1 || config.Concurrency > 64 {
		return errors.New("invalid compiler worker configuration")
	}
	roots := x509.NewCertPool()
	certificate, err := tls.LoadX509KeyPair(config.TLSCertFile, config.TLSKeyFile)
	if err != nil || !roots.AppendCertsFromPEM([]byte(config.ClientCAPEM)) {
		return errors.New("invalid compiler worker TLS configuration")
	}
	listener, err := net.Listen("tcp", config.Listen)
	if err != nil {
		return errors.New("cannot bind compiler listener")
	}
	defer listener.Close()
	server := &http.Server{
		Handler: compileworker.Handler(config.Concurrency),
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate},
			ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots,
		},
		ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 7 * time.Second,
		WriteTimeout: 14 * time.Second, IdleTimeout: 25 * time.Second, MaxHeaderBytes: 8192,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	probe, err := startRuntimeProbe(ctx, c.ProbeListen, func(context.Context) error { return nil })
	if err != nil {
		return err
	}
	defer probe.close()
	failures := make(chan error, 1)
	go func() { failures <- server.ServeTLS(listener, "", "") }()
	select {
	case <-ctx.Done():
	case err = <-failures:
	case err = <-probe.errors:
	}
	stop()
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if closeErr := server.Shutdown(shutdown); closeErr != nil {
		_ = server.Close()
		err = errors.Join(err, closeErr)
	}
	return err
}

func openRuntimeStore(ctx context.Context, c serveConfig) (*etcd.Store, func(), error) {
	waits, err := c.etcdTimeouts()
	if err != nil {
		return nil, nil, err
	}
	store, closeStore, err := openFencedStore(ctx, c.ETCD, c.Recovery, waits)
	if err != nil {
		return nil, nil, err
	}
	if site := c.siteID(); site != "" {
		store = store.WithSiteID(site)
	}
	objects, err := openReleaseObjects(c.ReleaseObjects)
	if err != nil {
		closeStore()
		return nil, nil, err
	}
	if objects != nil {
		store = store.WithReleaseObjects(objects)
		closeIntent := closeStore
		closeStore = func() { objects.CloseIdleConnections(); closeIntent() }
	}
	return store, closeStore, nil
}

func serveCoordinatorWorker(c serveConfig) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var store *etcd.Store
	var closeStore func()
	err := retryServeDependency(ctx, "etcd", serveDependencyRetryWindow, serveDependencyRetryInterval, serveDependencyAttemptTimeout,
		func(ctx context.Context) (err error) {
			store, closeStore, err = openRuntimeStore(ctx, c)
			return err
		})
	if err != nil {
		return err
	}
	defer closeStore()
	probe, err := startRuntimeProbe(ctx, c.ProbeListen, store.CheckControlWriter)
	if err != nil {
		return err
	}
	defer probe.close()
	coordinator := startRoutedCoordinator(ctx, store, c.RoutedCoordinator, true)
	bindingCoordinator := startBindingCoordinator(ctx, store, c.BindingCoordinator)
	var refresher *sync.WaitGroup
	if c.RuleSourceRefresh != nil {
		if c.RuleSourceRefresh.ServiceActor != "" {
			return errors.New("rule-source refresh propagation requires the combined serve component")
		}
		targets, err := validateRuleSourceRefresh(c.RuleSourceRefresh.Targets, c.RuleSourceRefresh.RuleSourceHosts)
		if err != nil {
			return fmt.Errorf("rule source refresh: %w", err)
		}
		refresher, err = startRuleSourceRefresh(ctx, store, targets, c.RuleSourceRefresh.RuleSourceHosts, nil, "")
		if err != nil {
			return fmt.Errorf("rule source refresh: %w", err)
		}
	}
	select {
	case <-ctx.Done():
	case err = <-probe.errors:
	}
	stop()
	coordinator.Wait()
	bindingCoordinator.Wait()
	if refresher != nil {
		refresher.Wait()
	}
	return err
}
