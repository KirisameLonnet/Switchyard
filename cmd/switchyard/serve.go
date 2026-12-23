// Control-plane service assembly: serve.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/adapters/postgres"
	"switchyard/internal/auth/admininit"
	"switchyard/internal/auth/authorizer"
	"switchyard/internal/auth/clientmtls"
	"switchyard/internal/auth/oryauth"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/observability"
	"switchyard/internal/service/audit"
	"switchyard/internal/service/binding"
	"switchyard/internal/service/console"
	"switchyard/internal/service/currentintent"
	egressservice "switchyard/internal/service/egress"
	"switchyard/internal/service/egresshealth"
	"switchyard/internal/service/inventory"
	"switchyard/internal/service/nativeimport"
	objectservice "switchyard/internal/service/objects"
	"switchyard/internal/service/preview"
	"switchyard/internal/service/release"
	"switchyard/internal/service/rulesourcerefresh"
	"switchyard/internal/service/siteconflict"
	"switchyard/internal/service/work"
)

// serveConfig is the control-plane assembly configuration. Deployment
// supplies every field; this service adds no defaults it cannot verify.
type serveConfig struct {
	ProbeListen        string                        `json:"probeListen,omitempty"`
	Compiler           *serveCompiler                `json:"compiler,omitempty"`
	HTTPListen         string                        `json:"httpListen"`
	BrowserOrigin      string                        `json:"browserOrigin"`
	GRPC               serveGRPC                     `json:"grpc"`
	TLSCertFile        string                        `json:"tlsCertFile"`
	TLSKeyFile         string                        `json:"tlsKeyFile"`
	BootstrapSocket    string                        `json:"bootstrapSocket"`
	WebRoot            string                        `json:"webRoot,omitempty"`
	ETCD               serveETCD                     `json:"etcd"`
	ETCDTimeouts       *etcdTimeoutSettings          `json:"etcdTimeouts,omitempty"`
	LeaderPreference   []string                      `json:"leaderPreference,omitempty"`
	Recovery           serveRecovery                 `json:"recoveryAuthority"`
	Ory                serveOry                      `json:"ory"`
	Postgres           servePG                       `json:"postgres"`
	NodeEnrollment     *serveNodeEnrollment          `json:"nodeEnrollment,omitempty"`
	DNSRuleSourceHosts []string                      `json:"dnsRuleSourceHosts,omitempty"`
	RuleSourceRefresh  *serveRuleSourceRefreshConfig `json:"ruleSourceRefresh,omitempty"`
	RoutedReceiptNodes []work.RoutedReceiptPrincipal `json:"routedReceiptNodes,omitempty"`
	// EgressDirectiveKeyFile is the Ed25519 seed that signs operator
	// directives for egress switching. It must be the same key the nodes
	// already trust; omit it to leave the directive RPC unimplemented.
	EgressDirectiveKeyFile string                      `json:"egressDirectiveKeyFile,omitempty"`
	DevicePolicyTargets    []devicePolicyTargetSetting `json:"devicePolicyTargets,omitempty"`
	RoutedCoordinator      []etcd.RoutedResourceScope  `json:"routedCoordinator,omitempty"`
	BindingCoordinator     []etcd.RoutedResourceScope  `json:"bindingCoordinator,omitempty"`
	ReleaseObjects         *releaseObjectsConfig       `json:"releaseObjects,omitempty"`
	AccountReplication     *serveAccountReplication    `json:"accountReplication,omitempty"`
	// SiteReplication enables the two-site intent replicator; omit it for a
	// single-site deployment.
	SiteReplication *serveSiteReplication `json:"siteReplication,omitempty"`
}

// serveGRPC lists the per-service strict gRPC listeners. Each service keeps
// its own bounded strict transport, so it is served on its own address.
type serveGRPC struct {
	CurrentIntent string `json:"currentIntent"`
	Release       string `json:"release"`
	Work          string `json:"work"`
	Preview       string `json:"preview"`
	Inventory     string `json:"inventory,omitempty"`
	Audit         string `json:"audit,omitempty"`
	ClientCAPEM   string `json:"clientCaPem"`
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
	Whoami                  string `json:"whoami"`
	CookieName              string `json:"cookieName"`
	PrincipalBinding        string `json:"principalBinding"`
	CAPEM                   string `json:"caPem"`
	AccountAdminSocket      string `json:"accountAdminSocket,omitempty"`
	AccountOperationKeyFile string `json:"accountOperationKeyFile,omitempty"`
}

// serveAccountReplication names the local PostgreSQL logical replication
// subscriptions to watch (one per replicated database, unique cluster-wide). Interval is a Go duration such as "15s"; empty means 15s.
type serveAccountReplication struct {
	Subscriptions []string `json:"subscriptions"`
	Interval      string   `json:"interval,omitempty"`
	// Peers optionally enables row comparison per subscription name.
	Peers map[string]serveReplicationPeer `json:"peers,omitempty"`
}

// serveReplicationPeer is a read-only connection to the peer site, for the
// database that holds the subscription's published tables. Neither DSN may carry
// a password: use passfile=/path (a PGPASSFILE-format file) in the DSN.
// LocalDSN is needed only when the published tables are not in the database
// serve already uses (for example the Kratos database).
type serveReplicationPeer struct {
	PeerDSN  string `json:"peerDsn"`
	LocalDSN string `json:"localDsn,omitempty"`
}

type servePG struct {
	DSN string `json:"dsn"`
	Key string `json:"key"`
}

// runServe wires the control-plane services and starts every listener.
func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	configPath := fs.String("config", "", "control-plane assembly configuration file")
	component := fs.String("component", string(componentAll), "all, api, compiler, or coordinator")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *configPath == "" || fs.NArg() != 0 {
		return fmt.Errorf("serve requires -config")
	}
	mode := serveComponent(*component)
	c, err := readServeComponentConfig(*configPath, mode)
	if err != nil {
		return err
	}
	switch mode {
	case componentCompiler:
		return serveCompilerWorker(c)
	case componentCoordinator:
		return serveCoordinatorWorker(c)
	}
	process, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	serverTLS, err := tls.LoadX509KeyPair(c.TLSCertFile, c.TLSKeyFile)
	if err != nil {
		return fmt.Errorf("load serve tls key pair: %w", err)
	}
	if leaf, err := x509.ParseCertificate(serverTLS.Certificate[0]); err == nil {
		subject := leaf.Subject.CommonName
		if subject == "" && len(leaf.DNSNames) != 0 {
			subject = leaf.DNSNames[0]
		}
		observability.CertificateExpiry("serve_tls", subject, leaf.NotAfter)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(c.Ory.CAPEM)) {
		return errors.New("invalid Ory CA")
	}
	clientRoots := x509.NewCertPool()
	if !clientRoots.AppendCertsFromPEM([]byte(c.GRPC.ClientCAPEM)) {
		return errors.New("invalid gRPC client CA")
	}
	observability.CertificateExpiriesFromPEM("kratos_ca", []byte(c.Ory.CAPEM))
	observability.CertificateExpiriesFromPEM("grpc_client_ca", []byte(c.GRPC.ClientCAPEM))
	observability.CertificateExpiriesFromPEM("etcd_ca", []byte(c.ETCD.CAPEM))
	observability.CertificateExpiriesFromPEM("recovery_etcd_ca", []byte(c.Recovery.ETCD.CAPEM))
	if c.Compiler != nil {
		observability.CertificateExpiriesFromPEM("compiler_ca", []byte(c.Compiler.CAPEM))
	}
	var store *etcd.Store
	var closeStore func()
	err = retryServeDependency(process, "etcd", serveDependencyRetryWindow, serveDependencyRetryInterval, serveDependencyAttemptTimeout,
		func(ctx context.Context) (err error) {
			store, closeStore, err = openRuntimeStore(ctx, c)
			return err
		})
	if err != nil {
		return err
	}
	defer closeStore()
	replicationCtx, stopReplication := context.WithCancel(process)
	conflictEvents := siteconflict.NewEventLog(100)
	replicator, waitReplication, err := startSiteReplication(replicationCtx, c, store, conflictEvents)
	if err != nil {
		stopReplication()
		return err
	}
	defer func() { stopReplication(); waitReplication() }()
	var checkCompiler func(context.Context) error
	if c.Compiler != nil {
		remote, err := c.Compiler.client()
		if err != nil {
			return err
		}
		defer remote.Close()
		checkCompiler = remote.Check
		store = store.WithCompiler(remote)
	}
	pool, err := pgxpool.New(context.Background(), c.Postgres.DSN)
	if err != nil {
		return errors.New("cannot configure control plane identity database")
	}
	defer pool.Close()
	if err := retryServeDependency(process, "postgres", serveDependencyRetryWindow, serveDependencyRetryInterval, serveDependencyAttemptTimeout,
		func(ctx context.Context) error { return pool.Ping(ctx) }); err != nil {
		return err
	}
	bootCtx, bootCancel := context.WithTimeout(process, 10*time.Second)
	defer bootCancel()
	leadership, err := pgxpool.New(context.Background(), c.Postgres.DSN)
	if err != nil {
		return errors.New("cannot configure the leadership lease database")
	}
	defer leadership.Close()
	if err := verifyProductIdentity(bootCtx, pool, c.Ory.PrincipalBinding, store); err != nil {
		return err
	}
	identityLocks, err := pgxpool.New(context.Background(), c.Postgres.DSN)
	if err != nil {
		return errors.New("cannot configure the identity admission database")
	}
	defer identityLocks.Close()
	admission := identityAdmission{pool: identityLocks, active: store.CheckIdentityWriter}
	state, err := postgres.NewBootstrapLedger(pool).ReadBootstrap(bootCtx)
	if err != nil || !state.Sealed || state.IdentityID == "" || admininit.VerifySealedSocket(c.BootstrapSocket) != nil {
		return errors.New("first administrator initialization or admin socket sealing is incomplete")
	}
	key, err := base64.StdEncoding.DecodeString(c.Postgres.Key)
	defer clear(key)
	if err != nil {
		return fmt.Errorf("postgres key encoding: %w", err)
	}
	limiter, err := postgres.NewLoginRateLimit(pool, key)
	if err != nil || limiter.Ready(bootCtx) != nil {
		return errors.New("postgres login rate limit is unavailable")
	}
	sessions, err := postgres.NewLocalSessions(pool, c.Ory.PrincipalBinding, store.IdentityAuthority())
	if err != nil {
		return errors.New("postgres local session admission is unavailable")
	}
	releaseIdentity, err := admission.hold(bootCtx)
	if err != nil {
		return errors.New("identity writer is unavailable")
	}
	err = sessions.Ready(bootCtx)
	releaseIdentity()
	if err != nil {
		return errors.New("postgres local session admission is unavailable")
	}
	providerVerifier := store.IdentityProviderVerifier()
	if providerVerifier != nil {
		if err := retryServeDependency(process, "kratos", serveDependencyRetryWindow, serveDependencyRetryInterval, serveDependencyAttemptTimeout,
			func(ctx context.Context) error {
				return oryauth.CheckProductionPeer(ctx, c.Ory.Whoami, roots, providerVerifier)
			}); err != nil {
			return fmt.Errorf("issued Kratos TLS identity is unavailable: %w", err)
		}
	}
	auth, err := oryauth.NewProduction(c.Ory.Whoami, c.Ory.CookieName, c.Ory.PrincipalBinding, roots, sessions, key, providerVerifier)
	clear(key)
	if err != nil {
		return fmt.Errorf("ory authenticator: %w", err)
	}
	browser, err := oryauth.NewBrowser(c.Ory.Whoami, c.BrowserOrigin, roots, limiter, auth)
	if err != nil {
		return fmt.Errorf("ory browser flows: %w", err)
	}
	authz, err := authorizer.New(store)
	if err != nil {
		return fmt.Errorf("authorizer: %w", err)
	}
	commitService, err := controller.NewAuditedCommitService(store, authz, store)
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
	previewController, err := controller.NewPublishingPreviewIntentService(ciService, commitService)
	if err != nil {
		return fmt.Errorf("preview controller: %w", err)
	}
	controlAuth := controlAuthenticator{browser: auth, grpc: clientmtls.Authenticator{}}
	grantLedger, err := postgres.NewGrantLedger(pool)
	if err != nil {
		return fmt.Errorf("console directory ledger: %w", err)
	}
	directoryService, err := console.New(controlAuth, consoleDirectoryQuery{store: store, ledger: grantLedger, authorizer: authz, intents: ciService, commits: commitService})
	if err != nil {
		return fmt.Errorf("console directory: %w", err)
	}
	auditProjection := postgres.NewAuditProjection(pool)
	auditQuery, err := controller.NewAuditQueryService(store, authz)
	if err != nil {
		return fmt.Errorf("audit query controller: %w", err)
	}
	auditService, err := audit.New(controlAuth, auditQuery)
	if err != nil {
		return fmt.Errorf("audit service: %w", err)
	}
	auditService.WithActorNames(func(ctx context.Context, ids []string) (map[string]string, error) {
		accounts, err := grantLedger.ReadLocalMemberAccounts(ctx, c.Ory.PrincipalBinding, ids)
		if err != nil {
			return nil, err
		}
		names := make(map[string]string, len(accounts))
		for id, account := range accounts {
			names[id] = account.Username
		}
		return names, nil
	})
	releaseService, err := release.New(controlAuth, commitService)
	if err != nil {
		return fmt.Errorf("release service: %w", err)
	}
	workService, err := work.New(controlAuth, workQueryService)
	if err != nil {
		return fmt.Errorf("work service: %w", err)
	}
	bindingService, err := binding.New(controlAuth, commitService, workService)
	if err != nil {
		return fmt.Errorf("binding service: %w", err)
	}
	bindingService.WithDeviceSummary((devicePolicyBrowser{authz: authz, store: store, work: workService}).newDeviceSummaryReader)
	objectLibraryService, err := objectservice.New(controlAuth, commitService)
	if err != nil {
		return fmt.Errorf("object library service: %w", err)
	}
	egressTargetService, err := egressservice.New(controlAuth, commitService)
	if err != nil {
		return fmt.Errorf("egress target service: %w", err)
	}
	// The directive authority signs with the control-plane key the nodes
	// already trust. Without the key the egress page is read-only.
	var egressIssuer *etcd.EgressSwitchDirectiveIssuer
	if signingKey, err := c.egressDirectiveSigningKey(); err != nil {
		return err
	} else if signingKey != nil {
		egressIssuer, err = etcd.NewEgressSwitchDirectiveIssuer(store, signingKey)
		clear(signingKey)
		if err != nil {
			return fmt.Errorf("egress directive authority: %w", err)
		}
		egressIssuer.WithAuthorization(func(ctx context.Context, actor, tenant string) error {
			_, err := authz.AuthorizeCommit(ctx, actor, tenant, tenant)
			return err
		})
	}
	healthQuery := egressHealthQuery{
		authz: authz, reader: store,
		lister: consoleDirectoryQuery{store: store, ledger: grantLedger, authorizer: authz, intents: ciService, commits: commitService},
		now:    func() time.Time { return time.Now().UTC() },
	}
	if egressIssuer != nil {
		healthQuery.issuer = egressIssuer
	}
	egressHealthService, err := egresshealth.New(controlAuth, healthQuery)
	if err != nil {
		return fmt.Errorf("egress health service: %w", err)
	}
	conflictConfig := siteconflict.Config{Authorizer: authz, Auditor: store, Events: conflictEvents}
	if replicator != nil {
		intentRoot, err := etcd.NewSiteReplicationStore(store)
		if err != nil {
			return fmt.Errorf("site conflict service: %w", err)
		}
		conflictConfig.Replication, conflictConfig.Root = replicator, intentRoot.Root()
	}
	conflictManager, err := siteconflict.NewManager(conflictConfig)
	if err != nil {
		return fmt.Errorf("site conflict service: %w", err)
	}
	conflictService, err := siteconflict.New(controlAuth, conflictManager)
	if err != nil {
		return fmt.Errorf("site conflict service: %w", err)
	}
	currentIntentService, err := currentintent.New(controlAuth, ciService)
	if err != nil {
		return fmt.Errorf("current intent service: %w", err)
	}
	previewService, err := preview.New(controlAuth, previewController)
	if err != nil {
		return fmt.Errorf("preview service: %w", err)
	}
	inventoryService, err := inventory.NewFencedCatalog(controlAuth, ingressSubjectQuery{store: store, authorizer: authz}, inventoryObservationQuery{store: store, authorizer: authz}, inventoryCatalogQuery{store: store, authorizer: authz}, inventoryInterfaceConfirmer{store: store, authorizer: authz})
	if err != nil {
		return fmt.Errorf("inventory service: %w", err)
	}

	addresses := []string{c.HTTPListen, c.GRPC.CurrentIntent, c.GRPC.Release, c.GRPC.Work, c.GRPC.Preview}
	if c.GRPC.Inventory != "" {
		addresses = append(addresses, c.GRPC.Inventory)
	}
	if c.GRPC.Audit != "" {
		addresses = append(addresses, c.GRPC.Audit)
	}
	listeners, err := bindControlListeners(addresses...)
	if err != nil {
		return err
	}
	defer closeControlListeners(listeners)
	httpServer := khttp.NewServer(
		khttp.Listener(listeners[0]),
		khttp.Timeout(15*time.Second),
		khttp.Filter(observeControlHTTP, auth.GuardHTTP),
		khttp.TLSConfig(&tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{serverTLS}}),
	)
	inventoryQuery := inventoryCatalogQuery{store: store, authorizer: authz}
	attachTopologyLinks(httpServer, controlAuth, inventoryQuery)
	attachTopologyPaths(httpServer, controlAuth, inventoryQuery)
	if err := attachTopologyPathPreparation(httpServer, c.BrowserOrigin, controlAuth, inventoryQuery, admission); err != nil {
		return err
	}
	enrollment, enrollmentCA, err := attachNodeEnrollment(httpServer, c, controlAuth, authz, store, grantLedger)
	if err != nil {
		return err
	}
	if enrollmentCA != nil {
		observability.CertificateExpiry("node_enrollment_ca", enrollmentCA.Subject.CommonName, enrollmentCA.NotAfter)
	}
	if enrollment != nil {
		defer enrollment.Close()
	}
	if err := attachNodeRetirement(httpServer, c.BrowserOrigin, controlAuth, authz, store); err != nil {
		return fmt.Errorf("node retirement: %w", err)
	}
	if err := attachTenantMembers(httpServer, c, controlAuth, authz, store, grantLedger, admission); err != nil {
		return fmt.Errorf("tenant members: %w", err)
	}
	if err := attachLocalAccounts(httpServer, c, roots, controlAuth, sessions, store, grantLedger, admission, state.IdentityID); err != nil {
		return fmt.Errorf("local accounts: %w", err)
	}
	if err := attachPolicyPackages(httpServer, c, controlAuth, authz, store, grantLedger, admission); err != nil {
		return fmt.Errorf("policy packages: %w", err)
	}
	if err := attachObjectLibraryLifecycle(httpServer, c, controlAuth, authz, store, grantLedger, admission); err != nil {
		return fmt.Errorf("object library lifecycle: %w", err)
	}
	if err := attachEgressRegistrations(httpServer, c, controlAuth, authz, store, grantLedger, admission); err != nil {
		return fmt.Errorf("egress registrations: %w", err)
	}
	if err := attachDevicePolicy(httpServer, c, controlAuth, authz, store, grantLedger, admission, commitService, workService); err != nil {
		return fmt.Errorf("device policy: %w", err)
	}
	if err := attachDNSRuleSources(httpServer, c, controlAuth, authz, store, admission); err != nil {
		return fmt.Errorf("DNS rule sources: %w", err)
	}
	if err := attachIngressSubjectAliases(httpServer, c.BrowserOrigin, controlAuth, authz, store); err != nil {
		return fmt.Errorf("ingress subject aliases: %w", err)
	}
	var nativeImport *nativeimport.Broker
	if c.GRPC.Inventory != "" && (enrollment != nil || len(c.RoutedReceiptNodes) != 0) {
		nativeImport, err = attachNativePolicyImport(httpServer, c, controlAuth, authz, store, admission)
		if err != nil {
			return fmt.Errorf("native policy import: %w", err)
		}
	}
	httpServer.ReadHeaderTimeout = 3 * time.Second
	httpServer.ReadTimeout = 10 * time.Second
	httpServer.WriteTimeout = 30 * time.Second
	httpServer.IdleTimeout = 30 * time.Second
	httpServer.MaxHeaderBytes = 64 << 10
	releaseHTTP, err := release.NewBrowserHTTPHandler(c.BrowserOrigin, releaseService)
	if err != nil {
		return fmt.Errorf("register release HTTP: %w", err)
	}
	httpServer.Handle("/v1/intent:submit", releaseHTTP)
	bindingHTTP, err := binding.NewHTTPHandler(c.BrowserOrigin, bindingService)
	if err != nil {
		return fmt.Errorf("binding HTTP handler: %w", err)
	}
	for _, path := range []string{"/v1/role-binding", "/v1/role-bindings:batchGet", "/v1/role-binding:preview", "/v1/role-binding:submit"} {
		httpServer.Handle(path, bindingHTTP)
	}
	objectsHTTP, err := objectservice.NewHTTPHandler(c.BrowserOrigin, objectLibraryService)
	if err != nil {
		return fmt.Errorf("object library HTTP handler: %w", err)
	}
	for _, path := range []string{"/v1/object-library", "/v1/object-library/sources", "/v1/object-library:preview", "/v1/object-library:submit"} {
		httpServer.Handle(path, objectsHTTP)
	}
	egressHealthHTTP, err := egresshealth.NewHTTPHandler(c.BrowserOrigin, egressHealthService)
	if err != nil {
		return fmt.Errorf("egress health HTTP handler: %w", err)
	}
	for _, path := range []string{"/v1/egress-health", "/v1/egress-health:pin", "/v1/egress-health:release", "/v1/egress-health:limit"} {
		httpServer.Handle(path, egressHealthHTTP)
	}
	conflictHTTP, err := siteconflict.NewHTTPHandler(c.BrowserOrigin, conflictService)
	if err != nil {
		return fmt.Errorf("site conflict HTTP handler: %w", err)
	}
	for _, path := range siteconflict.HTTPPaths {
		httpServer.Handle(path, conflictHTTP)
	}
	egressHTTP, err := egressservice.NewHTTPHandler(c.BrowserOrigin, egressTargetService)
	if err != nil {
		return fmt.Errorf("egress target HTTP handler: %w", err)
	}
	for _, path := range []string{"/v1/egress-target", "/v1/egress-target:preview", "/v1/egress-target:submit"} {
		httpServer.Handle(path, egressHTTP)
	}
	confirmationHTTP, err := inventory.NewConfirmationHTTPHandler(c.BrowserOrigin, inventoryService)
	if err != nil {
		return fmt.Errorf("register interface confirmation HTTP: %w", err)
	}
	httpServer.Handle("/v1/inventory/interface:confirm", confirmationHTTP)
	registrationHTTP, err := inventory.NewClientRegistrationHTTPHandler(c.BrowserOrigin, controlAuth, inventoryClientRegistrar{store: store, authorizer: authz})
	if err != nil {
		return fmt.Errorf("register client registration HTTP: %w", err)
	}
	httpServer.Handle("/v1/inventory/client:register", registrationHTTP)
	httpServer.HandlePrefix("/self-service/", admission.guard(browser))
	if err := console.RegisterHTTP(httpServer, directoryService); err != nil {
		return fmt.Errorf("register console directory: %w", err)
	}
	if err := currentintent.RegisterHTTP(httpServer, currentIntentService); err != nil {
		return fmt.Errorf("register current intent HTTP: %w", err)
	}
	if err := audit.RegisterHTTP(httpServer, auditService); err != nil {
		return fmt.Errorf("register audit HTTP: %w", err)
	}
	if err := work.RegisterHTTP(httpServer, workService); err != nil {
		return fmt.Errorf("register work HTTP: %w", err)
	}
	if err := inventory.RegisterHTTP(httpServer, inventoryService); err != nil {
		return fmt.Errorf("register inventory HTTP: %w", err)
	}
	previewHandler, err := preview.NewHTTPHandler(c.BrowserOrigin, previewService)
	if err != nil {
		return fmt.Errorf("preview HTTP handler: %w", err)
	}
	httpServer.Handle("/v1/intent:preview", previewHandler)
	if err := attachPolicyPreparationHTTP(httpServer, c.BrowserOrigin, store, controlAuth, authz); err != nil {
		return fmt.Errorf("register policy preparation HTTP: %w", err)
	}
	if c.WebRoot != "" {
		frontend, err := openConsole(c.WebRoot)
		if err != nil {
			return err
		}
		defer frontend.close()
		httpServer.HandlePrefix("/", frontend)
	}

	serverCreds := credentials.NewTLS(&tls.Config{
		MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{serverTLS},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientRoots,
	})
	releaseGRPC, err := release.NewGRPCServerWithConfigurations(releaseService, bindingService, objectLibraryService, egressTargetService, serverCreds, observability.GRPC)
	if err != nil {
		return fmt.Errorf("release gRPC server: %w", err)
	}
	currentIntentGRPC, err := currentintent.NewGRPCServer(currentIntentService, serverCreds, observability.GRPC)
	if err != nil {
		return fmt.Errorf("current intent gRPC server: %w", err)
	}
	var workGRPC grpcServer
	if len(c.RoutedReceiptNodes) == 0 {
		workGRPC, err = work.NewGRPCServer(workService, serverCreds, observability.GRPC)
	} else {
		receipts, receiptErr := work.NewRoutedReceiptService(clientmtls.Authenticator{}, store, c.RoutedReceiptNodes)
		if receiptErr != nil {
			return fmt.Errorf("routed receipt service: %w", receiptErr)
		}
		if enrollment != nil {
			receipts.WithEnrolledNodes(store.LookupServedNodeCertificate)
			receipts.WithStagedDependencies(func(ctx context.Context, scope domain.NodeRecoveryScope) (work.RoutedReceiptWriter, error) {
				return store.StaticRouteStageStore(ctx, scope)
			})
		}
		if egressIssuer != nil {
			receipts.WithEgressSwitchDirectives(egressIssuer)
		}
		// Configured nodes may present their rotated enrollment certificate.
		// Work reads still require grants and receipts a configured scope.
		workGRPC, err = work.NewGRPCServerWithReceipts(workService, receipts,
			nodeServerCredentials(serverCreds, serverTLS, clientRoots, enrollmentCA), observability.GRPC)
	}
	if err != nil {
		return fmt.Errorf("work gRPC server: %w", err)
	}
	previewGRPC, err := preview.NewGRPCServer(previewService, serverCreds, observability.GRPC)
	if err != nil {
		return fmt.Errorf("preview gRPC server: %w", err)
	}
	grpcServers := []grpcServer{currentIntentGRPC, releaseGRPC, workGRPC, previewGRPC}
	if c.GRPC.Inventory != "" {
		var observers []*inventory.ObservationService
		if len(c.RoutedReceiptNodes) != 0 || enrollment != nil {
			nodes := make([]inventory.NodeObservationPrincipal, len(c.RoutedReceiptNodes))
			for i, node := range c.RoutedReceiptNodes {
				nodes[i] = inventory.NodeObservationPrincipal{CertificateSHA256: node.CertificateSHA256, Scope: node.Scope}
			}
			var observer *inventory.ObservationService
			var err error
			if enrollment != nil {
				observer, err = inventory.NewEnrolledObservationService(clientmtls.Authenticator{}, store, nodes)
			} else {
				observer, err = inventory.NewObservationService(clientmtls.Authenticator{}, store, nodes)
			}
			if err != nil {
				return fmt.Errorf("inventory observation service: %w", err)
			}
			observers = append(observers, observer)
		}
		inventoryGRPC, err := inventory.NewObservedGRPCServer(inventoryService, nodeServerCredentials(serverCreds, serverTLS, clientRoots, enrollmentCA), observability.GRPC, observers...)
		if err != nil {
			return fmt.Errorf("inventory gRPC server: %w", err)
		}
		if enrollment != nil {
			registerNodeCertificateRotation(inventoryGRPC, enrollment)
			stageWriter := func(ctx context.Context, scope domain.NodeRecoveryScope, certificate string) (work.RoutedReceiptWriter, error) {
				return store.EnrolledRouteStageStore(ctx, scope, certificate)
			}
			v1.RegisterRoutedReceiptServiceServer(inventoryGRPC, work.NewEnrolledPolicyPreparationService(observers[0], store, stageWriter))
		}
		if nativeImport != nil {
			nodeImport, err := nativeimport.NewNode(nativeImport, observers[0])
			if err != nil {
				return fmt.Errorf("node policy import: %w", err)
			}
			v1.RegisterNativePolicyImportNodeServiceServer(inventoryGRPC, nodeImport)
		}
		grpcServers = append(grpcServers, inventoryGRPC)
	}

	if c.GRPC.Audit != "" {
		auditGRPC, err := audit.NewGRPCServer(auditService, serverCreds, observability.GRPC)
		if err != nil {
			return fmt.Errorf("audit gRPC server: %w", err)
		}
		grpcServers = append(grpcServers, auditGRPC)
	}

	ctx := process
	probe, err := startRuntimeProbe(ctx, c.ProbeListen, func(ctx context.Context) error {
		if err := store.CheckControlWriter(ctx); err != nil {
			return err
		}
		if err := pool.Ping(ctx); err != nil {
			return err
		}
		if err := admininit.VerifySealedSocket(c.BootstrapSocket); err != nil {
			return err
		}
		verify := providerVerifier
		if verify == nil {
			verify = func(tls.ConnectionState) error { return nil }
		}
		if err := oryauth.CheckProductionPeer(ctx, c.Ory.Whoami, roots, verify); err != nil {
			return err
		}
		if checkCompiler != nil {
			return checkCompiler(ctx)
		}
		return nil
	})
	if err != nil {
		return err
	}
	defer probe.close()
	leadershipWaits, err := c.etcdTimeouts()
	if err != nil {
		return err
	}
	leaderReconciler := startLeaderReconciler(ctx, leadershipWaits.authorityTimeouts(),
		store.IntentMaintenance(), store.RecoveryMaintenance(), c.LeaderPreference,
		func(ctx context.Context) (func(), bool, error) {
			return postgres.TryHoldLeadershipTransfer(ctx, leadership)
		})
	coordinator := startRoutedCoordinator(ctx, store, c.RoutedCoordinator, mode == componentAll)
	var refreshPublisher *rulesourcerefresh.CommitPublisher
	if c.RuleSourceRefresh != nil && c.RuleSourceRefresh.ServiceActor != "" {
		refreshPublisher = &rulesourcerefresh.CommitPublisher{
			Previewer: previewController,
			Commits:   commitService,
			Preparer:  newRuleSourceRefreshPreparer(store, authz),
			SyncDraft: newRuleSourceRefreshDraftSyncer(store, authz),
		}
	}
	var refresher *sync.WaitGroup
	if c.RuleSourceRefresh != nil && mode == componentAll {
		targets, err := validateRuleSourceRefresh(c.RuleSourceRefresh.Targets, c.RuleSourceRefresh.RuleSourceHosts)
		if err != nil {
			return fmt.Errorf("rule source refresh: %w", err)
		}
		refresher, err = startRuleSourceRefresh(ctx, store, targets, c.RuleSourceRefresh.RuleSourceHosts, refreshPublisher, c.RuleSourceRefresh.ServiceActor)
		if err != nil {
			return fmt.Errorf("rule source refresh: %w", err)
		}
	}
	replicationMonitor, err := startAccountReplicationMonitor(ctx, pool, c.AccountReplication)
	if err != nil {
		return err
	}
	bindingCoordinator := startBindingCoordinator(ctx, store, c.BindingCoordinator)
	projector := startAuditProjection(ctx, store, auditProjection)

	serveErrors := make(chan error, 1+len(grpcServers))
	go func() { serveErrors <- httpServer.Start(ctx) }()
	for i, server := range grpcServers {
		go func() { serveErrors <- server.Serve(listeners[i+1]) }()
	}
	select {
	case <-ctx.Done():
	case err = <-probe.errors:
	case err = <-serveErrors:
		if err == nil {
			err = errors.New("control plane listener stopped unexpectedly")
		}
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	drained := make(chan struct{})
	go func() {
		drainControlGRPC(shutdown, grpcServers)
		close(drained)
	}()
	if closeErr := httpServer.Stop(shutdown); closeErr != nil && !errors.Is(closeErr, http.ErrServerClosed) {
		_ = httpServer.Close()
		err = errors.Join(err, closeErr)
	}
	<-drained
	leaderReconciler.Wait()
	coordinator.Wait()
	bindingCoordinator.Wait()
	if refresher != nil {
		refresher.Wait()
	}
	replicationMonitor.Wait()
	projector.Wait()
	return err
}

// nodeServerCredentials is used by the listeners that serve nodes: they also
// trust the enrollment CA, when node enrollment is configured.
func nodeServerCredentials(base credentials.TransportCredentials, server tls.Certificate, clientRoots *x509.CertPool,
	enrollmentCA *x509.Certificate,
) credentials.TransportCredentials {
	if enrollmentCA == nil {
		return base
	}
	roots := clientRoots.Clone()
	roots.AddCert(enrollmentCA)
	return credentials.NewTLS(&tls.Config{
		MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{server},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots,
	})
}

func drainControlGRPC(ctx context.Context, servers []grpcServer) {
	var workers sync.WaitGroup
	for _, server := range servers {
		workers.Go(server.GracefulStop)
	}
	done := make(chan struct{})
	go func() {
		workers.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		for _, server := range servers {
			server.Stop()
		}
		<-done
	}
}

type controlAuthenticator struct {
	browser *oryauth.Authenticator
	grpc    clientmtls.Authenticator
}

func (a controlAuthenticator) AuthenticatedDisplayName(ctx context.Context) string {
	if a.browser == nil {
		return ""
	}
	return a.browser.AuthenticatedDisplayName(ctx)
}

func (a controlAuthenticator) RequireRetirementStepUp(ctx context.Context) error {
	if a.browser == nil {
		return oryauth.ErrRetirementStepUpRequired
	}
	return a.browser.RequireRetirementStepUp(ctx)
}

func (a controlAuthenticator) Authenticate(ctx context.Context) (inventory.Principal, error) {
	if _, ok := peer.FromContext(ctx); ok {
		return a.grpc.Authenticate(ctx)
	}
	return a.browser.Authenticate(ctx)
}

type grpcServer interface {
	Serve(net.Listener) error
	GracefulStop()
	Stop()
}

func bindControlListeners(addresses ...string) ([]net.Listener, error) {
	listeners := make([]net.Listener, 0, len(addresses))
	for _, address := range addresses {
		listener, err := net.Listen("tcp", address)
		if err != nil {
			closeControlListeners(listeners)
			return nil, fmt.Errorf("bind control plane listener: %w", err)
		}
		listeners = append(listeners, listener)
	}
	return listeners, nil
}

func closeControlListeners(listeners []net.Listener) {
	for _, listener := range listeners {
		_ = listener.Close()
	}
}

func readServeConfig(path string) (serveConfig, error) {
	return readServeComponentConfig(path, componentAll)
}

func readServeComponentConfig(path string, component serveComponent) (serveConfig, error) {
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
	if dec.Decode(new(any)) != io.EOF {
		return serveConfig{}, errors.New("trailing data in serve configuration")
	}
	switch component {
	case componentCompiler:
		if c.Compiler == nil {
			return serveConfig{}, errors.New("compiler config incomplete")
		}
		return c, nil
	case componentCoordinator, componentAll:
	case componentAPI:
		if c.Compiler == nil || len(c.RoutedCoordinator)+len(c.BindingCoordinator) != 0 || c.RuleSourceRefresh != nil {
			return serveConfig{}, errors.New("API component requires a compiler endpoint and separate coordinator scopes")
		}
	default:
		return serveConfig{}, errors.New("unknown serve component")
	}
	if c.ETCD.Root == "" || len(c.ETCD.Endpoints) == 0 || c.ETCD.CAPEM == "" ||
		c.Recovery.HeadKey == "" || c.Recovery.ClusterID == 0 || c.Recovery.AuthorityID == "" || c.Recovery.Epoch == "" {
		return serveConfig{}, errors.New("serve config incomplete")
	}
	if component != componentCoordinator &&
		(strings.TrimSpace(c.HTTPListen) == "" || c.BrowserOrigin == "" || c.GRPC.CurrentIntent == "" ||
			c.GRPC.Release == "" || c.GRPC.Work == "" || c.GRPC.Preview == "" || c.GRPC.ClientCAPEM == "" ||
			c.TLSCertFile == "" || c.TLSKeyFile == "" || c.BootstrapSocket == "" ||
			c.Ory.Whoami == "" || c.Ory.CookieName == "" || c.Ory.PrincipalBinding == "" || c.Ory.CAPEM == "" ||
			c.Postgres.DSN == "" || c.Postgres.Key == "") {
		return serveConfig{}, errors.New("serve config incomplete")
	}
	if err := validateSiteReplication(c.SiteReplication); err != nil {
		return serveConfig{}, err
	}
	if _, err := c.etcdTimeouts(); err != nil {
		return serveConfig{}, err
	}
	if err := validateLeaderPreference(c.LeaderPreference); err != nil {
		return serveConfig{}, err
	}
	if err := validateRoutedCoordinator(c.RoutedCoordinator); err != nil {
		return serveConfig{}, err
	}
	if err := validateBindingCoordinator(c.BindingCoordinator); err != nil {
		return serveConfig{}, err
	}
	if c.RuleSourceRefresh != nil {
		if _, err := validateRuleSourceRefresh(c.RuleSourceRefresh.Targets, c.RuleSourceRefresh.RuleSourceHosts); err != nil {
			return serveConfig{}, err
		}
		if len(c.RuleSourceRefresh.Targets) != 0 && c.RuleSourceRefresh.ServiceActor != "" &&
			!validServiceActor(c.RuleSourceRefresh.ServiceActor) {
			return serveConfig{}, errors.New("invalid rule-source refresh serviceActor")
		}
	}
	return c, nil
}

// validServiceActor accepts the operator-configured identity that publishes a
// refresh chain, using the same member-identifier bounds as tenant grants.
func validServiceActor(actor string) bool {
	return actor != "" && len(actor) <= 256 && utf8.ValidString(actor) && strings.TrimSpace(actor) == actor &&
		!strings.ContainsFunc(actor, unicode.IsControl)
}

// egressDirectiveSigningKey loads the optional directive seed. It is a private
// regular file, like every other signing seed, and is cleared by the caller.
func (c serveConfig) egressDirectiveSigningKey() (ed25519.PrivateKey, error) {
	if c.EgressDirectiveKeyFile == "" {
		return nil, nil
	}
	seed, err := readPrivateBootstrapFile(c.EgressDirectiveKeyFile, ed25519.SeedSize)
	if err != nil {
		return nil, errors.New("invalid egress directive signing key")
	}
	defer clear(seed)
	return ed25519.NewKeyFromSeed(seed), nil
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
