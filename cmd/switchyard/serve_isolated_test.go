//go:build switchyard_isolated_test

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	clientv3 "go.etcd.io/etcd/client/v3"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/adapters/postgres"
	"switchyard/internal/auth/commitpolicy"
	"switchyard/internal/auth/grantadmin"
	"switchyard/internal/auth/oryauth"
	"switchyard/internal/auth/policy"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/work"
)

var serveTestOrigin = consoleFixtureOrigin()

// This exercises the shipped entry points on disposable local dependencies.
func TestIsolatedServeBrowser(t *testing.T) {
	if os.Getenv("SWITCHYARD_SERVE_ISOLATED") != "1" {
		t.Skip("requires dedicated network-none Kratos and PostgreSQL containers")
	}
	interfaces, err := net.Interfaces()
	pid, pidErr := os.ReadFile("/proc/1/comm")
	mode := os.Getenv("SWITCHYARD_SERVE_TEST_MODE")
	emptyPersonal := personalEmptyNetworkFixture()
	browserAccounts := mode == localAccountsServeMode
	accountAdministration := browserAccounts || consoleDebugMode()
	if personalNetworkFixture() && !emptyPersonal {
		inventoryNativeScope = domain.NodeRecoveryScope{TenantID: "tenant-a", NodeID: "dorm-router", NamespaceID: "root"}
	}
	if err != nil || !serveTestInterfaces(interfaces, mode) ||
		pidErr != nil || strings.TrimSpace(string(pid)) != "kratos" || os.Geteuid() != 10000 {
		t.Fatal("unexpected isolation")
	}
	deadline := 85 * time.Second
	if bindingConsoleFixture() {
		deadline = 150 * time.Second
	}
	if meshConsoleFixture() {
		deadline = 15 * time.Minute
	}
	if consoleDebugMode() {
		deadline = 30 * 24 * time.Hour
	}
	if mode == inventoryOpenWrtServeMode || mode == inventoryOPNsenseServeMode || mode == roleBindingNativeMode {
		deadline = 150 * time.Second
	}
	if mode == linuxStageReturnMode && os.Getenv("SWITCHYARD_LINUX_STAGE") == "activate-upgrade" {
		deadline = 160 * time.Second
	}
	if mode == mixedNativeMode && os.Getenv("SWITCHYARD_MIXED_NATIVE_FAULT") == "upgrade" {
		deadline = 260 * time.Second
	}
	if mode == pfLiveServeMode || mode == openWrtLiveServeMode || wireGuardLiveMode(mode) || mode == mixedNativeMode || mixedStageScheduledMode(mode) {
		if deadline < 180*time.Second {
			deadline = 180 * time.Second
		}
	}
	if mode == pfLiveServeMode && opnsenseRebootFixture() {
		deadline = 220 * time.Second
	}
	if mode == openWrtLiveServeMode && os.Getenv("SWITCHYARD_OPENWRT_TEST_APPLY") == "successor" {
		deadline = 240 * time.Second
	}
	if mode == pfLiveServeMode && opnsensePowerCutFixture() {
		deadline = 270 * time.Second
	}
	if mode == pfLiveServeMode && (opnsenseFollowExpiryFixture() || opnsenseFollowConflictFixture()) {
		deadline = 250 * time.Second
	}
	if mixedNativeTakeover() {
		deadline = 300 * time.Second
	}
	if finalTopologyFixture() {
		deadline = 280 * time.Second
	}
	ctx, cancel := context.WithTimeout(t.Context(), deadline)
	defer cancel()
	waitForBootstrapSocket(t, ctx)
	dir := t.TempDir()
	password, err := os.ReadFile("/tmp/password")
	if err != nil {
		t.Fatal(err)
	}
	defer clear(password)
	var bootstrapKey, rateKey [32]byte
	rand.Read(bootstrapKey[:])
	rand.Read(rateKey[:])
	keyFile := filepath.Join(dir, "bootstrap.key")
	writeServeTestFile(t, keyFile, bootstrapKey[:])
	bootstrapPath := filepath.Join(dir, "bootstrap.json")
	writeServeTestJSON(t, bootstrapPath, bootstrapConfig{AdminSocket: isolatedBootstrapSocket, PostgresDSN: isolatedBootstrapDSN, RequestKeyFile: keyFile})
	bootstrap := exec.CommandContext(ctx, "/tmp/switchyard", "init-admin", "--config", bootstrapPath, "--username", "local-admin")
	bootstrap.Stdin = bytes.NewReader(password)
	bootstrap.Stderr = os.Stderr
	out, err := bootstrap.Output()
	if err != nil {
		t.Fatalf("product bootstrap failed: %v", err)
	}
	const principalNamespace = "isolated-installation"
	identityID := strings.TrimSpace(string(out))
	actor, err := oryauth.LocalPrincipalID(principalNamespace, identityID)
	if err != nil {
		t.Fatal("cannot map bootstrapped identity")
	}

	var authorityCfg, intentCfg serveETCD
	var authority, intent *clientv3.Client
	var recoveryProcess, intentProcess *os.Process
	var authorityMembers, intentMembers []*os.Process
	var intentServerKey string
	if mode == "serve-recovery-quorum" {
		authorityCfg, authority, _, authorityMembers = startServeTestQuorumAs(t, ctx, dir, "recovery", "", "recovery", "recovery-client")
		intentCfg, intent, intentServerKey, intentMembers = startServeTestQuorumAs(t, ctx, dir, "intent", "", "intent", "intent-client")
	} else if mode == "serve-quorum" {
		authorityCfg, authority, _, authorityMembers = startServeTestQuorum(t, ctx, dir, "recovery")
		intentCfg, intent, intentServerKey, intentMembers = startServeTestQuorum(t, ctx, dir, "intent")
	} else {
		authorityCfg, authority, _, recoveryProcess = startServeTestEtcd(t, ctx, dir, "recovery", "")
		intentCfg, intent, intentServerKey, intentProcess = startServeTestEtcd(t, ctx, dir, "intent", "")
	}
	const (
		authorityName = "isolated-recovery"
		authorityKey  = "/recovery/head"
		epoch         = "isolated-epoch"
		root          = "/switchyard-serve"
	)
	intentCfg.Root = root
	clusterID := func(client *clientv3.Client) uint64 {
		t.Helper()
		r, err := client.Get(ctx, "/fixture")
		if err != nil || r.Header.ClusterId == 0 {
			t.Fatalf("no cluster identity: %v", err)
		}
		return r.Header.ClusterId
	}
	writer, err := tls.LoadX509KeyPair(intentCfg.CertFile, intentCfg.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	head := etcd.WriterHead{
		AuthorityID: authorityName, Epoch: epoch, Generation: 1, State: "active", IntentClusterID: clusterID(intent),
		IntentServerKeys: []string{intentServerKey}, WriterCertificates: []string{serveTestDigest(writer.Certificate[0])},
	}
	var recoverySigningSeed []byte
	if nativeServeMode(mode) {
		recoverySigningSeed = make([]byte, ed25519.SeedSize)
		rand.Read(recoverySigningSeed)
		defer clear(recoverySigningSeed)
		signingKey := ed25519.NewKeyFromSeed(recoverySigningSeed)
		head.RecoverySigners = []domain.NodeRecoverySigner{{
			Scope:     domain.NodeRecoveryScope{TenantID: "tenant-a", NodeID: "router", NamespaceID: "test-router"},
			PublicKey: base64.RawURLEncoding.EncodeToString(signingKey.Public().(ed25519.PublicKey)),
		}}
		clear(signingKey)
	}
	var wireGuardSigningSeed []byte
	var opnsenseSigningSeed []byte
	var openWrtSigningSeed []byte
	var mixedSigners mixedReleaseSigners
	var meshSigning []ed25519.PrivateKey
	var inventorySigning ed25519.PrivateKey
	var inventoryOtherSigning ed25519.PrivateKey
	if nativeInventoryServeMode(mode) || roleBindingMode(mode) || mode == egressTargetServeMode || mode == inventoryConsoleMode && !emptyPersonal {
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		inventorySigning = private
		defer clear(private)
		head.RoutedSigners = []domain.NodeRecoverySigner{{Scope: inventoryNativeScope, PublicKey: base64.RawURLEncoding.EncodeToString(public)}}
		if mode == egressTargetServeMode || mode == inventoryConsoleMode {
			otherPublic, otherPrivate, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			inventoryOtherSigning = otherPrivate
			defer clear(inventoryOtherSigning)
			otherScope := inventoryNativeScope
			otherScope.TenantID = "tenant-b"
			if mode == inventoryConsoleMode {
				otherScope = inventoryConsoleOtherScope()
			}
			head.RoutedSigners = append(head.RoutedSigners, domain.NodeRecoverySigner{Scope: otherScope, PublicKey: base64.RawURLEncoding.EncodeToString(otherPublic)})
		}
		if personalNetworkFixture() {
			key := func(s domain.NodeRecoveryScope) string {
				return base64.RawURLEncoding.EncodeToString([]byte(s.TenantID)) + "/" + base64.RawURLEncoding.EncodeToString([]byte(s.NodeID)) + "/" + base64.RawURLEncoding.EncodeToString([]byte(s.NamespaceID))
			}
			slices.SortFunc(head.RoutedSigners, func(a, b domain.NodeRecoverySigner) int { return strings.Compare(key(a.Scope), key(b.Scope)) })
		}
	}
	if mixedServeMode(mode) {
		mixedSigners, head.RoutedSigners = newMixedReleaseSigners(t)
		defer clear(mixedSigners.linux)
		defer clear(mixedSigners.pf)
	}
	if meshConsoleFixture() {
		meshSigning, head.RoutedSigners = newMeshConsoleSigners(t)
		defer func() {
			for _, key := range meshSigning {
				clear(key)
			}
		}()
	}
	if openWrtReceiptFixture(mode) || finalTopologyFixture() {
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		openWrtSigningSeed = private.Seed()
		defer clear(openWrtSigningSeed)
		head.RoutedSigners = append(head.RoutedSigners, domain.NodeRecoverySigner{Scope: openWrtReceiptFixtureScope, PublicKey: base64.RawURLEncoding.EncodeToString(public)})
		clear(private)
	}
	if mode == "serve-opnsense-release" || mode == pfLiveServeMode || wireGuardServeMode(mode) {
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		releaseScope := domain.NodeRecoveryScope{TenantID: pfReleaseTenant, NodeID: pfReleaseNode, NamespaceID: pfReleaseScope}
		if wireGuardServeMode(mode) {
			releaseScope = domain.NodeRecoveryScope{TenantID: "tenant-a", NodeID: "wg-node", NamespaceID: "wg-data"}
		}
		if wireGuardLiveMode(mode) {
			wireGuardSigningSeed = private.Seed()
			defer clear(wireGuardSigningSeed)
		}
		if mode == pfLiveServeMode && opnsenseSignedReceiptFixture() {
			opnsenseSigningSeed = private.Seed()
			defer clear(opnsenseSigningSeed)
		}
		head.RoutedSigners = []domain.NodeRecoverySigner{{
			Scope:     releaseScope,
			PublicKey: base64.RawURLEncoding.EncodeToString(public),
		}}
		clear(private)
	}
	if mode == "serve-routed-upgrade" || mode == "serve-routed-source-upgrade" || mode == "serve-routed-choice" || mode == "serve-routed-import" || mode == "serve-routed-watch" || routedMultiServeMode(mode) {
		seeds := [][]byte{make([]byte, ed25519.SeedSize), make([]byte, ed25519.SeedSize)}
		for i, node := range []string{"router", "router-foreign"} {
			rand.Read(seeds[i])
			key := ed25519.NewKeyFromSeed(seeds[i])
			head.RoutedSigners = append(head.RoutedSigners, domain.NodeRecoverySigner{
				Scope:     domain.NodeRecoveryScope{TenantID: "tenant-a", NodeID: node, NamespaceID: routedTestNamespace(mode, i)},
				PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)),
			})
			clear(key)
		}
		writeServeTestFile(t, "/tmp/routed-signing.seed", seeds[0])
		writeServeTestFile(t, "/tmp/routed-foreign.seed", seeds[1])
		clear(seeds[0])
		clear(seeds[1])
	}
	if mode == "serve-identity-restore" || mode == "serve-reset-account" || accountAdministration || successorServeMode(mode) || mode == mixedTakeoverMode || mixedNativeTakeover() {
		pool, err := pgxpool.New(ctx, isolatedBootstrapDSN)
		if err != nil {
			t.Fatal(err)
		}
		origin, err := postgres.ReadProductIdentityDatabase(ctx, pool)
		pool.Close()
		if err != nil {
			t.Fatal(err)
		}
		native := origin
		native.Schema = "public"
		head.IdentityOrigin = &domain.IdentityOrigin{PrincipalBinding: principalNamespace, Product: origin, Kratos: native}
		if mode == "serve-reset-account" || accountAdministration || successorServeMode(mode) || mode == mixedTakeoverMode || mixedNativeTakeover() {
			head.KratosServerKeys = []string{serveTestProviderDigest(t)}
		}
	}
	recovery := serveRecovery{ETCD: authorityCfg, HeadKey: authorityKey, ClusterID: clusterID(authority), AuthorityID: authorityName, Epoch: epoch}
	provision := filepath.Join(dir, "provision.json")
	provisionConfig := provisionAuthorityConfig{Intent: intentCfg, Recovery: recovery, Head: head}
	writeServeTestJSON(t, provision, provisionConfig)
	for i := 0; i < 2; i++ {
		command := exec.CommandContext(ctx, "/tmp/switchyard", "provision-authority", "--config", provision)
		command.Stderr = os.Stderr
		if err := command.Run(); err != nil {
			t.Fatalf("provision authority attempt %d failed: %v", i+1, err)
		}
	}
	provisionConfig.Recovery.Epoch, provisionConfig.Head.Epoch = "another-epoch", "another-epoch"
	writeServeTestJSON(t, provision, provisionConfig)
	if err := exec.CommandContext(ctx, "/tmp/switchyard", "provision-authority", "--config", provision).Run(); err == nil {
		t.Fatal("provisioning issued a second epoch outside recovery")
	}
	t.Log("the real provisioning command issued the first recovery epoch exactly once")
	operator := filepath.Join(dir, "operator.json")
	writeServeTestJSON(t, operator, authorizeConfig{Intent: intentCfg, Recovery: recovery, PostgresDSN: isolatedBootstrapDSN, BootstrapSocket: isolatedBootstrapSocket})
	initial := map[string]grantadmin.Change{}
	tenants := []string{"tenant-a", "tenant-b", "tenant-control"}
	if emptyPersonal {
		tenants = tenants[:1]
	}
	for _, tenant := range tenants {
		change := grantadmin.Change{OperationID: "grant-1", TenantID: tenant, Commit: []commitpolicy.Grant{}, Read: []policy.Grant{}}
		if emptyPersonal {
			change.Read = append(change.Read, policy.Grant{Actor: actor, Resource: tenant, Operation: domain.AuthOperationInventoryNodeList})
			change.Commit = append(change.Commit,
				commitpolicy.Grant{Actor: actor, Resource: tenant, Operation: domain.AuthOperationNodeEnrollment},
				commitpolicy.Grant{Actor: actor, Resource: tenant, Operation: domain.AuthOperationTenantManage})
		} else if tenant != "tenant-b" {
			change.Commit = append(change.Commit, commitpolicy.Grant{Actor: actor, Resource: "policy", Operation: commitpolicy.OperationCommitIntent})
			change.Read = append(change.Read, policy.Grant{Actor: actor, Resource: "policy", Operation: controller.IntentReadOperation})
			if mode == "serve-console" || mode == "serve-release" || routedServeMode(mode) || nativeServeMode(mode) {
				change.Read = append(change.Read, policy.Grant{Actor: actor, Resource: "policy", Operation: controller.WorkReadOperation})
			}
			if tenant == "tenant-a" && (mode == "serve-console" || mode == "serve-large-node-crash" ||
				mode == "serve-routed-work" && os.Getenv("SWITCHYARD_ROUTED_WORK_BROWSER") == "1") {
				change.Read = append(change.Read, policy.Grant{Actor: actor, Resource: "policy", Operation: controller.WorkListOperation})
			}
			if mode == "serve-release" && tenant == "tenant-a" {
				for _, resource := range []string{"policy", "other-policy"} {
					change.Read = append(change.Read, policy.Grant{Actor: actor, Resource: resource, Operation: controller.WorkArtifactReadOperation})
				}
				for _, resource := range []string{"policy", "legacy-policy"} {
					change.Read = append(change.Read, policy.Grant{Actor: actor, Resource: resource, Operation: controller.WorkListOperation})
				}
				change.Commit = append(change.Commit, commitpolicy.Grant{Actor: actor, Resource: "legacy-policy", Operation: commitpolicy.OperationCommitIntent})
			}
			if (mode == "serve-large-release" || mode == "serve-opnsense-release" || mode == pfLiveServeMode || openWrtServeMode(mode) || mixedServeMode(mode)) && tenant == "tenant-a" {
				for _, operation := range []string{controller.WorkReadOperation, controller.WorkArtifactReadOperation, controller.WorkListOperation} {
					change.Read = append(change.Read, policy.Grant{Actor: actor, Resource: "policy", Operation: operation})
				}
			}
			if mode == "serve-large-recovery-activate" && tenant == "tenant-a" {
				change.Read = append(change.Read, policy.Grant{Actor: actor, Resource: "policy", Operation: controller.WorkArtifactReadOperation})
			}
		}
		if finalTopologyFixture() && tenant == "tenant-a" {
			change.Commit = append(change.Commit, commitpolicy.Grant{Actor: actor, Resource: finalOpenWrtResource, Operation: controller.CommitIntentOperation})
			for _, operation := range []string{controller.IntentReadOperation, controller.WorkReadOperation, controller.WorkArtifactReadOperation} {
				change.Read = append(change.Read, policy.Grant{Actor: actor, Resource: finalOpenWrtResource, Operation: operation})
			}
			if finalTopologyBrowser() {
				change.Read = append(change.Read, policy.Grant{Actor: actor, Resource: finalOpenWrtResource, Operation: controller.WorkListOperation})
			}
		}
		initial[tenant] = change
		runServeTestAuthorize(t, ctx, dir, operator, change, 1)
	}
	changed := initial["tenant-a"]
	changed.Read = []policy.Grant{}
	if err := serveTestAuthorize(t, ctx, dir, operator, changed).Run(); err == nil {
		t.Fatal("reusing a grant operation identifier accepted a different snapshot")
	}
	runServeTestAuthorize(t, ctx, dir, operator, initial["tenant-a"], 1)
	if successorServeMode(mode) {
		next := initial["tenant-a"]
		next.OperationID, next.ExpectedRevision = "grant-2", 1
		runServeTestAuthorize(t, ctx, dir, operator, next, 2)
	}
	t.Log("the authorization command published real PostgreSQL grants and enforced operation identity")
	pem, err := os.ReadFile("/tmp/cert.pem")
	if err != nil {
		t.Fatal(err)
	}
	relay := startServeTestRelay(t)
	var machines serveTestMachineCertificates
	if consoleDebugMode() {
		machines = newServeTestMachineCertificatesFor(t, 31*24*time.Hour)
	} else if meshConsoleFixture() {
		machines = newServeTestMachineCertificatesFor(t, 15*time.Minute)
	} else if mode == pfLiveServeMode && opnsenseReportFixture() || openWrtReceiptFixture(mode) || mode == mixedNativeMode || nativeInventoryServeMode(mode) || roleBindingMode(mode) || mode == objectLibraryServeMode || mode == egressTargetServeMode || mode == inventoryConsoleMode {
		machines = newServeTestMachineCertificatesFor(t, 5*time.Minute)
	} else {
		machines = newServeTestMachineCertificates(t)
	}
	config := serveConfig{
		BrowserOrigin: serveTestOrigin, TLSCertFile: "/tmp/cert.pem", TLSKeyFile: "/tmp/key.pem", BootstrapSocket: isolatedBootstrapSocket,
		ETCD: intentCfg, Recovery: recovery,
		Ory:      serveOry{Whoami: "https://" + relay.listener.Addr().String(), CookieName: "ory_kratos_session", PrincipalBinding: principalNamespace, CAPEM: string(pem)},
		Postgres: servePG{DSN: isolatedBootstrapDSN, Key: base64.StdEncoding.EncodeToString(rateKey[:])},
	}
	if accountAdministration {
		configureServeTestAccountAdmin(t, ctx, dir, &config)
	}
	nativeAccountProvider := strings.TrimPrefix(config.Ory.Whoami, "https://")
	if browserAccounts {
		relay.replaceTarget(nativeAccountProvider)
		config.Ory.Whoami = "https://" + relay.listener.Addr().String()
	}
	var largeStorage *serveTestReleaseStorage
	if mode == "serve-large-release" || mode == "serve-large-node" || mode == "serve-large-node-crash" || mode == "serve-large-recovery-activate" {
		largeStorage = startServeTestReleaseStorage(t, ctx, pem)
		config.ReleaseObjects = largeStorage.config
	}
	config.GRPC = serveGRPC{
		CurrentIntent: "127.0.0.1:0", Release: "127.0.0.1:0", Work: "127.0.0.1:0", Preview: "127.0.0.1:0",
		ClientCAPEM: machines.caPEM,
	}
	if mode == inventoryServeMode || nativeInventoryServeMode(mode) || roleBindingMode(mode) || mode == egressTargetServeMode || mode == inventoryConsoleMode {
		config.GRPC.Inventory = inventoryFirstGRPC
	}
	if nativeInventoryServeMode(mode) || roleBindingMode(mode) || mode == egressTargetServeMode || mode == inventoryConsoleMode && !emptyPersonal {
		config.RoutedReceiptNodes = []work.RoutedReceiptPrincipal{{CertificateSHA256: serveTestDigest(machines.authorized.Certificate[0]), Scope: inventoryNativeScope}}
	}
	if mode == egressTargetServeMode || mode == inventoryConsoleMode && !emptyPersonal {
		config.GRPC.Release = egressTargetFirstGRPC
		otherScope := inventoryNativeScope
		otherScope.TenantID = "tenant-b"
		if mode == inventoryConsoleMode {
			otherScope = inventoryConsoleOtherScope()
		}
		config.RoutedReceiptNodes = append(config.RoutedReceiptNodes, work.RoutedReceiptPrincipal{CertificateSHA256: serveTestDigest(machines.unassigned.Certificate[0]), Scope: otherScope})
	}
	if personalNetworkFixture() {
		config.GRPC.Work = "127.0.0.1:8555"
		config.NodeEnrollment = personalNetworkEnrollment(t, dir)
	}
	if emptyPersonal {
		config.NodeEnrollment.PackageDirectory = "/tmp/console-node-packages"
		config.NodeEnrollment.BootstrapCAFile = "/tmp/cert.pem"
	} else if personalNetworkFixture() {
		config.RoutedCoordinator = []etcd.RoutedResourceScope{
			{TenantID: "tenant-a", ResourceID: "policy"}, {TenantID: "tenant-a", ResourceID: "company-policy"},
		}
		company := inventoryConsoleOtherScope()
		config.DevicePolicyTargets = []devicePolicyTargetSetting{
			{TenantID: company.TenantID, NodeID: company.NodeID, NamespaceID: company.NamespaceID, ResourceID: "company-policy"},
			{TenantID: inventoryNativeScope.TenantID, NodeID: inventoryNativeScope.NodeID, NamespaceID: inventoryNativeScope.NamespaceID, ResourceID: "policy"},
		}
	}
	if meshConsoleFixture() {
		config.NodeEnrollment = personalNetworkEnrollment(t, dir)
		config.NodeEnrollment.InventoryEndpoint = config.GRPC.Inventory
		config.GRPC.Work = "127.0.0.1:8555"
		config.RoutedCoordinator = []etcd.RoutedResourceScope{{TenantID: "tenant-a", ResourceID: "policy"}}
		config.RoutedReceiptNodes = meshConsoleReceiptNodes(machines)
	}
	if roleBindingMode(mode) {
		config.GRPC.Release = roleBindingFirstGRPC
		config.GRPC.Work = roleBindingFirstWorkGRPC
		for _, subject := range roleBindingServeSubjects() {
			config.BindingCoordinator = append(config.BindingCoordinator, etcd.RoutedResourceScope{TenantID: subject.TenantID, ResourceID: domain.RoleBindingResourceID(subject)})
		}
	}
	if mode == objectLibraryServeMode {
		config.GRPC.Release = objectLibraryFirstGRPC
	}
	if mode == objectLibraryServeMode || mode == roleBindingServeMode {
		config.GRPC.Audit = auditFirstGRPC
	}
	if mode == "serve-large-release" {
		next := initial["tenant-a"]
		next.OperationID, next.ExpectedRevision = "grant-large-work-machine", 1
		machine := "mtls:v1:" + serveTestDigest(machines.authorized.Certificate[0])
		next.Read = append(next.Read, policy.Grant{Actor: machine, Resource: "policy", Operation: controller.WorkArtifactReadOperation})
		runServeTestAuthorize(t, ctx, dir, operator, next, 2)
		config.GRPC.Work = "127.0.0.1:8555"
	}
	conflictBrowser := mode == "serve-routed-conflict" && os.Getenv("SWITCHYARD_ROUTED_WORK_BROWSER") == "2"
	mixedBrowser := mode == mixedReleaseMode && os.Getenv("SWITCHYARD_ROUTED_WORK_BROWSER") == "3"
	if mode == "serve-console" || mode == inventoryConsoleMode || catalogConsoleFixture() || mode == "serve-routed-work" && os.Getenv("SWITCHYARD_ROUTED_WORK_BROWSER") == "1" || conflictBrowser || mixedBrowser || finalTopologyBrowser() {
		config.WebRoot = "/tmp/web-dist"
	}
	if mode == "serve-grpc" {
		config.GRPC.CurrentIntent, config.GRPC.Release = "127.0.0.1:8553", "127.0.0.1:8554"
		config.GRPC.Work, config.GRPC.Preview = "127.0.0.1:8555", "127.0.0.1:8556"
		startServeTestReplica(t, ctx, dir, config, "127.0.0.1:8443")
		serveTestGRPC(t, ctx, dir, operator, config, pem, machines)
		return
	}
	if mode == "serve-routed-work" || mode == "serve-routed-watch" || routedScheduleServeMode(mode) {
		next := initial["tenant-a"]
		next.OperationID, next.ExpectedRevision = "grant-2-routed-work-machine", 1
		machine := "mtls:v1:" + serveTestDigest(machines.authorized.Certificate[0])
		next.Read = append(next.Read, policy.Grant{Actor: machine, Resource: "policy", Operation: controller.WorkReadOperation})
		runServeTestAuthorize(t, ctx, dir, operator, next, 2)
		config.GRPC.Work = "127.0.0.1:8555"
		config.RoutedReceiptNodes = routedReceiptTestPrincipals(machines)
	}
	if routedScheduleServeMode(mode) {
		config.RoutedCoordinator = []etcd.RoutedResourceScope{{TenantID: "tenant-a", ResourceID: "policy"}}
	}
	if mode == pfLiveServeMode && opnsenseReportFixture() {
		config.GRPC.Work = pfReceiptFirst
		config.RoutedReceiptNodes = []work.RoutedReceiptPrincipal{
			{CertificateSHA256: serveTestDigest(machines.authorized.Certificate[0]),
				Scope: domain.NodeRecoveryScope{TenantID: pfReleaseTenant, NodeID: pfReleaseNode, NamespaceID: pfReleaseScope}},
			{CertificateSHA256: serveTestDigest(machines.unassigned.Certificate[0]),
				Scope: domain.NodeRecoveryScope{TenantID: pfReleaseTenant, NodeID: pfReleaseNode, NamespaceID: "foreign-scope"}},
		}
	}
	if mode == mixedScheduleMode || mixedStageScheduledMode(mode) || mode == mixedNativeMode || mode == pfLiveServeMode && opnsenseFollowFixture() {
		config.RoutedCoordinator = []etcd.RoutedResourceScope{{TenantID: pfReleaseTenant, ResourceID: "policy"}}
	}
	if openWrtReceiptFixture(mode) {
		config.GRPC.Work = pfReceiptFirst
		config.RoutedReceiptNodes = []work.RoutedReceiptPrincipal{
			{CertificateSHA256: serveTestDigest(machines.authorized.Certificate[0]), Scope: openWrtReceiptFixtureScope},
			{CertificateSHA256: serveTestDigest(machines.unassigned.Certificate[0]),
				Scope: domain.NodeRecoveryScope{TenantID: "tenant-a", NodeID: "node-1", NamespaceID: "foreign-scope"}},
		}
	}
	if mixedStageTransportMode(mode) {
		config.GRPC.Work = pfReceiptFirst
		config.RoutedReceiptNodes = []work.RoutedReceiptPrincipal{
			{CertificateSHA256: serveTestDigest(machines.authorized.Certificate[0]), Scope: mixedLinuxScope},
			{CertificateSHA256: serveTestDigest(machines.unassigned.Certificate[0]), Scope: mixedPFScope},
		}
		if finalTopologyFixture() {
			config.RoutedReceiptNodes = append(config.RoutedReceiptNodes, work.RoutedReceiptPrincipal{
				CertificateSHA256: serveTestDigest(machines.bystander.Certificate[0]), Scope: openWrtReceiptFixtureScope,
			})
		}
	}
	const replicaOne, replicaTwo = "127.0.0.1:8443", "127.0.0.1:8444"
	if os.Getenv("SWITCHYARD_SPLIT_SERVE") == "1" {
		config = startSplitServeTestWorkers(t, ctx, dir, config)
		config.ProbeListen = "127.0.0.1:19093"
	}
	firstReplica := startServeTestReplica(t, ctx, dir, config, replicaOne)
	peerConfig := config
	if config.ProbeListen != "" {
		peerConfig.ProbeListen = "127.0.0.1:19094"
	}
	if config.GRPC.Audit != "" {
		peerConfig.GRPC.Audit = auditSecondGRPC
	}
	if mode == objectLibraryServeMode {
		peerConfig.GRPC.Release = objectLibrarySecondGRPC
	}
	if mode == egressTargetServeMode || mode == inventoryConsoleMode {
		peerConfig.GRPC.Release = egressTargetSecondGRPC
	}
	if mode == inventoryServeMode || nativeInventoryServeMode(mode) || roleBindingMode(mode) || mode == egressTargetServeMode || mode == inventoryConsoleMode {
		peerConfig.GRPC.Inventory = inventorySecondGRPC
	}
	if roleBindingMode(mode) {
		peerConfig.GRPC.Release = roleBindingSecondGRPC
		peerConfig.GRPC.Work = roleBindingSecondWorkGRPC
	}
	if mode == pfLiveServeMode && opnsenseReportFixture() || openWrtReceiptFixture(mode) || mixedStageTransportMode(mode) {
		peerConfig.GRPC.Work = pfReceiptSecond
	}
	if mode == "serve-large-release" {
		peerConfig.GRPC.Work = "127.0.0.1:0"
	}
	if mode == "serve-routed-work" || mode == "serve-routed-watch" {
		peerConfig.GRPC.Work = routedWorkReceiptPeer
	}
	if routedScheduleServeMode(mode) {
		peerConfig.GRPC.Work = net.JoinHostPort(routedWorkControlAddress, "8555")
	}
	if personalNetworkFixture() || meshConsoleFixture() {
		peerConfig.GRPC.Work = "127.0.0.1:8556"
	}
	if meshConsoleFixture() {
		peerConfig.RoutedCoordinator = nil
	}
	secondReplica := startServeTestReplica(t, ctx, dir, peerConfig, replicaTwo)
	if config.ProbeListen != "" {
		verifyServeTestOperations(t, ctx, config.ProbeListen)
		verifyServeTestOperations(t, ctx, peerConfig.ProbeListen)
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := serveTestClient(t, replicaOne, pem, jar)
	peer := serveTestClient(t, replicaTwo, pem, jar)
	readPath := "/v1/current-intent?tenantId=tenant-a&resourceId=policy"
	if code, _ := serveTestRequest(t, ctx, client, http.MethodGet, readPath, nil, false); code != http.StatusUnauthorized {
		t.Fatalf("anonymous read returned %d", code)
	}
	action, csrf := serveTestLoginFlow(t, ctx, client)
	credentials := []byte(testJSON(t, map[string]string{"method": "password", "identifier": "local-admin", "password": string(password), "csrf_token": csrf}))
	defer clear(credentials)
	code, loginReply := serveTestRequest(t, ctx, peer, http.MethodPost, action, credentials, true)
	if mode == "serve-routed-authority" {
		// A fresh login flow retries the setup's explicit unavailable
		// outcome. Assignment validity assertions still exercise one call.
		for attempt := 0; attempt < 2 && code == http.StatusServiceUnavailable; attempt++ {
			t.Logf("routed fixture login setup received 503 (identity guard: %t, login handler: %t)",
				bytes.Equal(loginReply, []byte("Identity service unavailable\n")), bytes.Equal(loginReply, []byte("Login unavailable\n")))
			action, csrf := serveTestLoginFlow(t, ctx, peer)
			body := []byte(testJSON(t, map[string]string{"method": "password", "identifier": "local-admin", "password": string(password), "csrf_token": csrf}))
			code, loginReply = serveTestRequest(t, ctx, peer, http.MethodPost, action, body, true)
			clear(body)
		}
	}
	if code != http.StatusOK {
		t.Fatalf("valid login through second replica returned %d", code)
	}
	t.Log("real Ory login on one origin succeeded across both serve replicas")
	if mode == "serve-retirement-step-up" {
		serveTestRetirementStepUp(t, ctx, client, peer, password)
		return
	}
	if browserAccounts {
		serveTestBrowserAccounts(t, ctx, pem, client, peer, replicaOne, replicaTwo, nativeAccountProvider, relay, func(reviewer string) {
			change := initial["tenant-a"]
			change.OperationID, change.ExpectedRevision = "grant-reviewer", 1
			change.Read = append(change.Read, policy.Grant{Actor: reviewer, Resource: "policy", Operation: controller.IntentReadOperation})
			runServeTestAuthorize(t, ctx, dir, operator, change, 2)
		})
		return
	}
	if mode == inventoryConsoleMode {
		if meshConsoleFixture() {
			serveTestMeshConsole(t, ctx, dir, operator, config, authority, intent, pem, machines, initial["tenant-a"], actor, meshSigning)
			return
		}
		if emptyPersonal {
			serveTestEmptyPersonalNetwork(t, ctx, config, intent)
			return
		}
		if personalNetworkFixture() {
			serveTestPersonalNetwork(t, ctx, dir, operator, config, authority, intent, pem, machines, initial, actor, inventorySigning, inventoryOtherSigning)
			return
		}
		if bindingConsoleFixture() {
			seedConsoleDebugPolicy(t, ctx, client)
		}
		serveTestInventoryConsole(t, ctx, dir, operator, config, client, peer, pem, machines, initial, actor, inventorySigning, inventoryOtherSigning)
		return
	}
	if mode == egressTargetServeMode {
		serveTestEgressTargets(t, ctx, dir, operator, config, client, peer, pem, machines, initial, actor, inventorySigning, inventoryOtherSigning)
		return
	}
	if mode == objectLibraryServeMode {
		serveTestObjectLibraries(t, ctx, dir, operator, config, client, peer, pem, machines, initial, actor)
		if catalogConsoleFixture() {
			return
		}
		serveTestAudit(t, ctx, dir, operator, config, client, peer, pem, machines, initial["tenant-a"], actor, firstReplica, secondReplica, intent,
			domain.ObjectLibraryResourceID("tenant-a", "集合-α"), 3, 3, v1.AuditMutation_AUDIT_MUTATION_OBJECT_LIBRARY)
		return
	}
	if mode == roleBindingNativeMode {
		serveTestNativeRoleBinding(t, ctx, dir, operator, config, authority, intent, client, peer, pem, machines, initial, actor, inventorySigning)
		return
	}
	if roleBindingMode(mode) {
		serveTestRoleBindings(t, ctx, dir, operator, config, authority, intent, client, peer, pem, machines, initial, actor, inventorySigning)
		subject := roleBindingServeSubjects()[0]
		serveTestAudit(t, ctx, dir, operator, config, client, peer, pem, machines, initial[subject.TenantID], actor, firstReplica, secondReplica, intent,
			domain.RoleBindingResourceID(subject), 5, 4, v1.AuditMutation_AUDIT_MUTATION_ROLE_BINDING)
		return
	}
	if nativeInventoryServeMode(mode) {
		serveTestNativeInventory(t, ctx, dir, operator, config, authority, intent, client, peer, pem, machines, initial, actor, inventorySigning)
		return
	}
	if mode == inventoryServeMode {
		serveTestIngressSubjects(t, ctx, dir, operator, config, intent, client, peer, pem, machines, initial, actor)
		return
	}
	if mode == "serve-recovery-reserve" {
		serveTestProviderBinding(t, ctx, dir, config, relay, client, readPath)
	}
	if mode == "serve-reset-native" {
		serveTestNativeReset(t, ctx, dir, pem, identityID, password, client)
		return
	}
	if mode == "serve-identity-maintenance" {
		serveTestIdentityMaintenance(t, ctx, dir, config, pem, password, identityID, client)
		return
	}
	if mode == "serve-identity-restore" {
		serveTestIdentityRestore(t, ctx, dir, config, pem, password, identityID, client)
		return
	}
	if mode == "serve-release" {
		serveTestAtomicRelease(t, ctx, dir, config, intent, client, peer, firstReplica)
		return
	}
	if mode == "serve-large-release" {
		serveTestLargeRelease(t, ctx, dir, config, intent, client, peer, largeStorage, machines.authorized)
		return
	}
	if mode == "serve-opnsense-release" || mode == pfLiveServeMode {
		if mode == pfLiveServeMode {
			var stageReport func(string)
			if opnsenseReportFixture() {
				stageReport = func(path string) { stageGuestReceiptConfig(t, path, pem, machines) }
			}
			stageOPNsenseGuest(t, ctx, dir, config, opnsenseSigningSeed, stageReport)
		}
		serveTestOPNsenseRelease(t, ctx, dir, config, intent, authority, client, peer)
		return
	}
	if mixedServeMode(mode) {
		serveTestMixedRelease(t, ctx, dir, config, intent, authority, client, peer, mixedSigners, pem, machines,
			routedSchedulingReplicas{processes: [2]serveTestReplica{firstReplica, secondReplica},
				configs: [2]serveConfig{config, peerConfig}, addresses: [2]string{replicaOne, replicaTwo}, intent: intentProcess})
		if finalTopologyFixture() {
			openWrtMachine := machines
			openWrtMachine.authorized, openWrtMachine.bystander = machines.bystander, machines.authorized
			stageReport := func(path string) { stageGuestReceiptConfig(t, path, pem, openWrtMachine) }
			serveTestOpenWrtBlockRelease(t, ctx, dir, config, intent, authority, client, peer, openWrtSigningSeed, stageReport, finalOpenWrtResource)
			if finalTopologyBrowser() {
				waitConsoleDone(t, ctx)
			}
		}
		return
	}
	if openWrtServeMode(mode) {
		var stageReport func(string)
		if openWrtReceiptFixture(mode) {
			stageReport = func(path string) { stageGuestReceiptConfig(t, path, pem, machines) }
		}
		serveTestOpenWrtBlockRelease(t, ctx, dir, config, intent, authority, client, peer, openWrtSigningSeed, stageReport, "policy")
		return
	}
	if routedServeMode(mode) {
		if wireGuardLiveMode(mode) {
			stageWireGuardGuest(t, ctx, dir, wireGuardSigningSeed)
		}
		serveTestRoutedRelease(t, ctx, dir, config, intent, authority, client, peer, mode, pem, machines,
			routedSchedulingReplicas{processes: [2]serveTestReplica{firstReplica, secondReplica},
				configs: [2]serveConfig{config, peerConfig}, addresses: [2]string{replicaOne, replicaTwo}, intent: intentProcess})
		return
	}
	if nativeServeMode(mode) {
		var oldSource []*os.Process
		if successorServeMode(mode) {
			oldSource = intentMembers
			if intentProcess != nil {
				oldSource = []*os.Process{intentProcess}
			}
		}
		serveTestPublishedNode(t, ctx, dir, config, authority, intent, client, recoverySigningSeed,
			nativeRecoveryFixture{oldIntent: oldSource, authority: authorityMembers, oldController: firstReplica.Process, passwordRelay: relay}, largeStorage)
		return
	}
	intentJSON := `{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant-a","rules":[],"addressGroups":[],"defaultAction":{"kind":"block"}}`
	submission := []byte(testJSON(t, map[string]any{"tenantId": "tenant-a", "resourceId": "policy", "requestId": "request-a",
		"idempotencyKey": "key-a", "createIfAbsent": true, "intentJson": base64.StdEncoding.EncodeToString([]byte(intentJSON))}))
	if code, _ := serveTestRequest(t, ctx, client, http.MethodPost, "/v1/intent:submit", submission, false); code != http.StatusForbidden {
		t.Fatalf("submission without same-origin metadata returned %d", code)
	}
	if code, _ := serveTestRequest(t, ctx, client, http.MethodPost, "/v1/intent:submit", submission, true); code != http.StatusOK {
		t.Fatalf("authorized submit returned %d", code)
	}
	controlIntent := strings.Replace(intentJSON, "tenant-a", "tenant-control", 1)
	if mode == "serve-console" {
		controlIntent = strings.Replace(controlIntent, `"defaultAction":{"kind":"block"}`, `"defaultAction":{"kind":"route","egress":"baseline-egress"}`, 1)
	}
	control := []byte(testJSON(t, map[string]any{"tenantId": "tenant-control", "resourceId": "policy", "requestId": "request-control",
		"idempotencyKey": "key-control", "createIfAbsent": true, "intentJson": base64.StdEncoding.EncodeToString([]byte(controlIntent))}))
	if code, _ := serveTestRequest(t, ctx, client, http.MethodPost, "/v1/intent:submit", control, true); code != http.StatusOK {
		t.Fatalf("control tenant submit returned %d", code)
	}
	if code, body := serveTestRequest(t, ctx, peer, http.MethodGet, readPath, nil, false); code != http.StatusOK || !bytes.Contains(body, []byte(base64.StdEncoding.EncodeToString([]byte(intentJSON)))) {
		t.Fatalf("authorized read did not return committed bytes: status %d", code)
	}
	if code, _ := serveTestRequest(t, ctx, peer, http.MethodGet, "/v1/current-intent?tenantId=tenant-b&resourceId=policy", nil, false); code != http.StatusForbidden {
		t.Fatalf("foreign tenant read returned %d", code)
	}
	if mode == "serve-reset-account" {
		serveTestDurableReset(t, ctx, dir, config, pem, identityID, password, readPath, client, peer)
		return
	}
	if mode == "serve-quorum" {
		serveTestQuorumFailure(t, ctx, client, readPath, []byte(intentJSON), submission,
			[]isolatedQuorum{
				{name: "intent", client: intent, endpoints: intentCfg.Endpoints, processes: intentMembers},
				{name: "recovery", client: authority, endpoints: authorityCfg.Endpoints, processes: authorityMembers},
			})
		return
	}
	if mode == "serve-console" {
		registerServeCompilation(t, ctx, dir, config, "tenant-a", 1)
		serveTestConsole(t, ctx, client, readPath, func() {
			change := initial["tenant-a"]
			change.OperationID, change.ExpectedRevision = "console-revoke-work-list", 1
			change.Read = slices.DeleteFunc(append([]policy.Grant(nil), change.Read...), func(grant policy.Grant) bool {
				return grant.Operation == controller.WorkListOperation
			})
			runServeTestAuthorize(t, ctx, dir, operator, change, 2)
		})
		return
	}
	var earlierSnapshot string
	if mode == "serve-restore" {
		earlierSnapshot = filepath.Join(dir, "before-concurrent-updates.db")
		saveServeTestSnapshot(t, ctx, intent, earlierSnapshot)
	}
	checkClosed := func(client *http.Client) {
		t.Helper()
		if code, _ := serveTestRequest(t, ctx, client, http.MethodGet, readPath, nil, false); code != http.StatusServiceUnavailable {
			t.Fatalf("read during fault returned %d", code)
		}
		if code, _ := serveTestRequest(t, ctx, client, http.MethodPost, "/v1/intent:submit", submission, true); code != http.StatusServiceUnavailable {
			t.Fatalf("replay during fault returned %d", code)
		}
	}
	relay.setBlocked(true)
	checkClosed(client)
	relay.setBlocked(false)
	if code, _ := serveTestRequest(t, ctx, peer, http.MethodGet, readPath, nil, false); code != http.StatusOK {
		t.Fatalf("read after Ory connection recovery returned %d", code)
	}
	if err := intentProcess.Signal(syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	defer intentProcess.Signal(syscall.SIGCONT)
	checkClosed(peer)
	if err := intentProcess.Signal(syscall.SIGCONT); err != nil {
		t.Fatal(err)
	}
	if code, body := serveTestRequest(t, ctx, client, http.MethodGet, readPath, nil, false); code != http.StatusOK || !bytes.Contains(body, []byte(base64.StdEncoding.EncodeToString([]byte(intentJSON)))) {
		t.Fatalf("read after intent quorum recovery returned %d or changed bytes", code)
	}
	t.Log("unreachable Ory and suspended etcd rejected reads and replay; the same cookie read the original version after recovery")
	serveTestConcurrentCommit(t, ctx, client, peer)
	serveTestRevokeGrants(t, ctx, dir, operator, initial["tenant-a"], intent, root, recoveryProcess, client, peer, submission)
	if earlierSnapshot != "" {
		serveTestRestoredAuthority(t, ctx, dir, config, intent, earlierSnapshot, client, readPath)
		if code, _ := serveTestRequest(t, ctx, peer, http.MethodPost, "/v1/intent:submit", submission, true); code != http.StatusServiceUnavailable {
			t.Fatalf("restoring a pre-revocation snapshot enabled old authorized replay: %d", code)
		}
		if code, _ := serveTestRequest(t, ctx, peer, http.MethodGet, "/self-service/login/browser", nil, true); code != http.StatusServiceUnavailable {
			t.Fatalf("restoring or comparing an intent snapshot reopened identity admission: %d", code)
		}
		return
	}
	if mode == "serve-password" {
		serveTestPasswordChange(t, ctx, dir, config, pem, password, readPath, firstReplica.Process, client, peer, jar, relay)
		return
	}
	browserURL, _ := url.Parse(serveTestOrigin)
	session := jar.Cookies(browserURL)
	if code, _ := serveTestRequest(t, ctx, peer, http.MethodPost, "/self-service/logout", nil, true); code != http.StatusNoContent {
		t.Fatalf("logout returned %d", code)
	}
	if code, _ := serveTestRequest(t, ctx, client, http.MethodGet, readPath, nil, false); code != http.StatusUnauthorized {
		t.Fatalf("read after logout returned %d", code)
	}
	staleJar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	staleJar.SetCookies(browserURL, session)
	if code, _ := serveTestRequest(t, ctx, serveTestClient(t, replicaTwo, pem, staleJar), http.MethodGet, readPath, nil, false); code != http.StatusServiceUnavailable {
		t.Fatalf("revoked cookie replay returned %d", code)
	}
	t.Log("serve committed and read the exact bytes; denied a foreign tenant and required login after logout")

	remaining := 7
	if mode == "serve" {
		serveTestAccountDisable(t, ctx, dir, config, pem, identityID, password, readPath, intentProcess)
		remaining -= 3 // Existing session, overlapping login and disabled login.
	}
	action, csrf = serveTestLoginFlow(t, ctx, client)
	wrong := []byte(testJSON(t, map[string]string{"method": "password", "identifier": "local-admin", "password": "invalid-isolated-test-password", "csrf_token": csrf}))
	for i := 0; i <= remaining; i++ {
		target := [](*http.Client){client, peer}[i%2]
		status, _ := serveTestRequest(t, ctx, target, http.MethodPost, action, wrong, true)
		if i < remaining && status != http.StatusBadRequest {
			t.Fatalf("wrong login attempt %d returned %d", i+1, status)
		}
		if i == remaining && status != http.StatusTooManyRequests {
			t.Fatalf("shared account quota did not apply to replica two: %d", status)
		}
	}
	t.Log("the replicas shared the account quota, including successful password verification")
	serveTestSharedSourceAndGlobalQuota(t, ctx, rateKey[:])
}

func serveTestConsole(t *testing.T, ctx context.Context, client *http.Client, readPath string, revokeHistory func()) {
	t.Helper()
	if err := os.WriteFile("/tmp/console-ready", []byte("ready\n"), 0600); err != nil {
		t.Fatal(err)
	}
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	revoked := false
	for {
		if request, _ := os.ReadFile("/tmp/console-revoke-history"); !revoked && string(request) == "requested\n" {
			revokeHistory()
			writeServeTestFile(t, "/tmp/console-history-revoked", []byte("revoked\n"))
			revoked = true
		}
		if ready, _ := os.ReadFile("/tmp/console-done"); string(ready) == "verified\n" {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("browser did not complete the real control-plane workflow")
		case <-ticker.C:
		}
	}
	code, content := serveTestRequest(t, ctx, client, http.MethodGet, readPath, nil, false)
	var result struct {
		Revision string `json:"revision"`
		Intent   string `json:"intentJson"`
	}
	expectRevocation := os.Getenv("SWITCHYARD_POLICY_HISTORY_BROWSER") != "1"
	if code != http.StatusOK || json.Unmarshal(content, &result) != nil || result.Revision != "5" || revoked != expectRevocation {
		t.Fatalf("authoritative revision or Work list revocation did not match the browser run: %d %s %t", code, result.Revision, revoked)
	}
	raw, err := base64.StdEncoding.DecodeString(result.Intent)
	if err != nil || bytes.Contains(raw, []byte("203.0.113.0/24")) {
		t.Fatal("browser admitted the stale draft or returned invalid committed intent")
	}
	for _, source := range []string{"192.0.2.0/24", "198.18.0.0/24", "198.18.1.0/24", "198.18.2.0/24"} {
		if !bytes.Contains(raw, []byte(source)) {
			t.Fatalf("expected browser rule %s is missing from committed intent", source)
		}
	}
	if expectRevocation {
		t.Log("the actual served console published four intent revisions, while a real authorization update revoked enumeration only")
	} else {
		t.Log("the actual served console retained all four publications after the read-only comparison")
	}
}

func serveTestAccountDisable(t *testing.T, ctx context.Context, dir string, config serveConfig, pem []byte, identity string, password []byte, readPath string, intent *os.Process) {
	t.Helper()
	newBrowser := func(address string) (*http.Client, *cookiejar.Jar) {
		t.Helper()
		jar, err := cookiejar.New(nil)
		if err != nil {
			t.Fatal(err)
		}
		return serveTestClient(t, address, pem, jar), jar
	}
	loginBody := func(token string) []byte {
		return []byte(testJSON(t, map[string]string{"method": "password", "identifier": "local-admin", "password": string(password), "csrf_token": token}))
	}
	live, liveJar := newBrowser("127.0.0.1:8443")
	peer := serveTestClient(t, "127.0.0.1:8444", pem, liveJar)
	path, token := serveTestLoginFlow(t, ctx, live)
	body := loginBody(token)
	defer clear(body)
	if code, _ := serveTestRequest(t, ctx, live, http.MethodPost, path, body, true); code != http.StatusOK {
		t.Fatalf("login before disable returned %d", code)
	}
	if code, _ := serveTestRequest(t, ctx, peer, http.MethodGet, readPath, nil, false); code != http.StatusOK {
		t.Fatalf("account lost valid access before disable: %d", code)
	}

	pool, err := pgxpool.New(ctx, isolatedBootstrapDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	_, err = pool.Exec(ctx, `
		CREATE FUNCTION switchyard_identity.test_pause_session_admission() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF NEW.username IS NOT NULL THEN
				PERFORM pg_advisory_xact_lock(38777);
			END IF;
			RETURN NEW;
		END $$;
		CREATE TRIGGER test_pause_session_admission BEFORE INSERT
		ON switchyard_identity.local_accounts FOR EACH ROW EXECUTE FUNCTION switchyard_identity.test_pause_session_admission();`)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Rollback(t.Context())
	if _, err := lock.Exec(ctx, "SELECT pg_advisory_xact_lock(38777)"); err != nil {
		t.Fatal(err)
	}
	pending, pendingJar := newBrowser("127.0.0.1:8444")
	path, token = serveTestLoginFlow(t, ctx, pending)
	pendingBody := loginBody(token)
	defer clear(pendingBody)
	type outcome struct {
		code int
		err  error
	}
	result := make(chan outcome, 1)
	go func() {
		code, _, err := serveTestExchange(ctx, pending, http.MethodPost, path, pendingBody, true)
		result <- outcome{code, err}
	}()
	waitServeTest(t, ctx, nil, func() bool {
		var n int
		err := pool.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()
			AND wait_event_type = 'Lock' AND wait_event = 'advisory' AND query LIKE 'INSERT INTO switchyard_identity.local_accounts%'`).Scan(&n)
		return err == nil && n == 1
	})
	operator := filepath.Join(dir, "account-operator.json")
	writeServeTestJSON(t, operator, accountOperatorConfig{
		Intent: config.ETCD, Recovery: config.Recovery, PostgresDSN: isolatedBootstrapDSN,
		BootstrapSocket: isolatedBootstrapSocket, PrincipalBinding: config.Ory.PrincipalBinding,
	})
	disable := func(id string) error {
		return exec.CommandContext(ctx, "/tmp/switchyard", "disable-account", "--config", operator, "--identity", id).Run()
	}
	if err := intent.Signal(syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	defer intent.Signal(syscall.SIGCONT)
	admitted := make(chan outcome, 1)
	go func() {
		code, _, err := serveTestExchange(ctx, peer, http.MethodGet, readPath, nil, false)
		admitted <- outcome{code, err}
	}()
	waitServeTest(t, ctx, nil, func() bool {
		var n int
		err := pool.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()
			AND state = 'idle in transaction' AND query LIKE 'SELECT account.credential_version FROM switchyard_identity.local_accounts%'`).Scan(&n)
		return err == nil && n == 1
	})
	disabled := make(chan error, 1)
	go func() { disabled <- disable(identity) }()
	waitServeTest(t, ctx, nil, func() bool {
		var n int
		err := pool.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()
			AND wait_event_type = 'Lock' AND wait_event <> 'advisory' AND query LIKE 'INSERT INTO switchyard_identity.local_accounts AS account%'`).Scan(&n)
		return err == nil && n == 1
	})
	if err := intent.Signal(syscall.SIGCONT); err != nil {
		t.Fatal(err)
	}
	if got := <-admitted; got.err != nil || got.code != http.StatusOK {
		t.Fatalf("request admitted before disable failed after store resumed: %d, %v", got.code, got.err)
	}
	if err := <-disabled; err != nil {
		t.Fatalf("actual disable command failed: %v", err)
	}
	if err := lock.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if got := <-result; got.err != nil || got.code != http.StatusBadRequest {
		t.Fatalf("password verified before disabling activated afterwards: %d, %v", got.code, got.err)
	}
	if err := disable(identity); err != nil {
		t.Fatalf("retry of disable command failed: %v", err)
	}
	if err := disable("29958c75-9325-4c73-ae07-f809a10db306"); err == nil {
		t.Fatal("disable reported success for unknown identity")
	}
	for _, browser := range []*http.Client{live, peer} {
		if code, _ := serveTestRequest(t, ctx, browser, http.MethodGet, readPath, nil, false); code != http.StatusUnauthorized {
			t.Fatalf("previously active cookie passed after disable: %d", code)
		}
	}
	browserURL, _ := url.Parse(serveTestOrigin)
	for _, cookie := range pendingJar.Cookies(browserURL) {
		if cookie.Name == config.Ory.CookieName {
			t.Fatal("disabled account received a session cookie")
		}
	}
	path, token = serveTestLoginFlow(t, ctx, pending)
	disabledBody := loginBody(token)
	defer clear(disabledBody)
	if code, _ := serveTestRequest(t, ctx, pending, http.MethodPost, path, disabledBody, true); code != http.StatusBadRequest {
		t.Fatalf("fresh login for disabled account returned %d", code)
	}
	var version int64
	var accountDisabled bool
	if err := pool.QueryRow(ctx, `SELECT credential_version, disabled FROM switchyard_identity.local_accounts WHERE identity_id = $1`, identity).
		Scan(&version, &accountDisabled); err != nil || version != 2 || !accountDisabled {
		t.Fatalf("durable disable state mismatch: %d, %t, %v", version, accountDisabled, err)
	}
	t.Log("account disable waited for a protected read already admitted on another replica")
	t.Log("the real disable command invalidated existing sessions on both replicas and blocked a password already verified by Kratos from activating")
}

func serveTestSharedSourceAndGlobalQuota(t *testing.T, ctx context.Context, key []byte) {
	t.Helper()
	makeLimiter := func() (*pgxpool.Pool, *postgres.LoginRateLimit) {
		t.Helper()
		pool, err := pgxpool.New(ctx, isolatedBootstrapDSN)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		limiter, err := postgres.NewLoginRateLimit(pool, key)
		if err != nil {
			t.Fatal(err)
		}
		return pool, limiter
	}
	pool, first := makeLimiter()
	_, second := makeLimiter()
	admit := func(limiter *postgres.LoginRateLimit, source netip.Addr, want bool) {
		t.Helper()
		ok, err := limiter.Admit(ctx, source, "")
		if err != nil || ok != want {
			t.Fatalf("limit did not enforce source/global budget: %t, %v", ok, err)
		}
	}
	source := netip.MustParseAddr("127.0.0.2")
	for i := 0; i < 24; i++ {
		admit([]*postgres.LoginRateLimit{first, second}[i%2], source, true)
	}
	admit(second, source, false)
	var count int
	if err := pool.QueryRow(ctx, "SELECT attempts FROM switchyard_identity.login_rate_state").Scan(&count); err != nil || count <= 24 || count >= 128 {
		t.Fatalf("unexpected real login and source budget use: %d, %v", count, err)
	}
	for i := count; i < 128; i++ {
		admit([]*postgres.LoginRateLimit{first, second}[i%2], netip.AddrFrom4([4]byte{127, 10, 0, byte(i)}), true)
	}
	admit(first, netip.MustParseAddr("127.0.0.3"), false)
	var unrelatedKey [32]byte
	rand.Read(unrelatedKey[:])
	wrong, err := postgres.NewLoginRateLimit(pool, unrelatedKey[:])
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := wrong.Admit(ctx, source, ""); ok || err == nil {
		t.Fatal("a replica with a different digest key bypassed existing limits")
	}
	t.Log("two PostgreSQL pools enforced the source and global budgets and rejected a mismatched digest key")
}

func saveServeTestSnapshot(t *testing.T, ctx context.Context, client *clientv3.Client, path string) {
	t.Helper()
	stream, err := client.SnapshotWithVersion(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Snapshot.Close()
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	size, err := io.Copy(file, io.LimitReader(stream.Snapshot, 16<<20))
	closeErr := file.Close()
	if err != nil || closeErr != nil || size == 0 || size >= 16<<20 {
		t.Fatalf("could not save isolated snapshot: %v, %v", err, closeErr)
	}
}

func serveTestRestoredAuthority(t *testing.T, ctx context.Context, dir string, config serveConfig, original *clientv3.Client,
	snapshot string, browser *http.Client, currentPath string) {
	t.Helper()
	operator := filepath.Join(dir, "maintenance.json")
	maintenance := maintenanceConfig{Intent: config.ETCD, Recovery: config.Recovery}
	writeServeTestJSON(t, operator, maintenance)
	premature := exec.CommandContext(ctx, "/tmp/switchyard", "checkpoint-authority", "--config", operator)
	if output, err := premature.CombinedOutput(); err == nil || !bytes.Contains(output, []byte(etcd.ErrCheckpoint.Error())) {
		t.Fatalf("checkpoint did not reject the active epoch: %v", err)
	}
	mirrorPath := config.ETCD.Root + "/authority/writer-head"
	mirror, err := original.Get(ctx, mirrorPath)
	if err != nil || len(mirror.Kvs) != 1 {
		t.Fatalf("missing issued writer mirror: %v", err)
	}
	wrongRoot := maintenance
	wrongRoot.Intent.Root += "-unissued"
	wrongMirror := wrongRoot.Intent.Root + "/authority/writer-head"
	if _, err := original.Put(ctx, wrongMirror, string(mirror.Kvs[0].Value)); err != nil {
		t.Fatal(err)
	}
	wrongConfig := filepath.Join(dir, "wrong-root.json")
	writeServeTestJSON(t, wrongConfig, wrongRoot)
	wrongCommand := exec.CommandContext(ctx, "/tmp/switchyard", "maintenance", "--config", wrongConfig)
	if output, err := wrongCommand.CombinedOutput(); err == nil || !bytes.Contains(output, []byte(etcd.ErrWriterClosed.Error())) {
		t.Fatalf("maintenance accepted an unissued root with the same mirror: %v", err)
	}
	if _, err := original.Delete(ctx, wrongMirror); err != nil {
		t.Fatal(err)
	}
	// Force pagination without depending on how many business keys each
	// authorization and commit happens to store.
	const sentinels = 51
	witness := func(i int) string { return fmt.Sprintf("%s/checkpoint-test/%03d", config.ETCD.Root, i) }
	ops := make([]clientv3.Op, 0, sentinels)
	for i := range sentinels {
		ops = append(ops, clientv3.OpPut(witness(i), "sealed"))
	}
	if _, err := original.Txn(ctx).Then(ops...).Commit(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		command := exec.CommandContext(ctx, "/tmp/switchyard", "maintenance", "--config", operator)
		command.Stderr = os.Stderr
		if err := command.Run(); err != nil {
			t.Fatalf("maintenance attempt %d failed: %v", i+1, err)
		}
	}
	if code, _ := serveTestRequest(t, ctx, browser, http.MethodGet, currentPath, nil, false); code != http.StatusServiceUnavailable {
		t.Fatalf("old live process read after maintenance: %d", code)
	}
	capture := func() ([]byte, error) {
		return exec.CommandContext(ctx, "/tmp/switchyard", "checkpoint-authority", "--config", operator).Output()
	}
	type captured struct {
		output []byte
		err    error
	}
	concurrent := make(chan captured, 1)
	go func() {
		output, err := capture()
		concurrent <- captured{output, err}
	}()
	record, err := capture()
	second := <-concurrent
	var checkpoint etcd.WriterCheckpoint
	if err != nil || second.err != nil || !bytes.Equal(record, second.output) || json.Unmarshal(record, &checkpoint) != nil ||
		checkpoint.Records <= sentinels || checkpoint.IntentRoot != config.ETCD.Root {
		t.Fatalf("concurrent checkpoints did not converge: %v, %v", err, second.err)
	}
	sealedSnapshot := filepath.Join(dir, "after-maintenance.db")
	saveServeTestSnapshot(t, ctx, original, sealedSnapshot)
	restoredConfig, restored, _, _ := startServeTestEtcd(t, ctx, dir, "restored-intent", snapshot)
	restoredConfig.Root = config.ETCD.Root
	encode := base64.RawURLEncoding.EncodeToString
	recordKey := config.ETCD.Root + "/tenants/" + encode([]byte("tenant-a")) + "/resources/" + encode([]byte("policy")) + "/current"
	revision := func(client *clientv3.Client) (uint64, uint64) {
		t.Helper()
		response, err := client.Get(ctx, recordKey)
		if err != nil || len(response.Kvs) != 1 {
			t.Fatalf("snapshot has no expected current record: %v", err)
		}
		var record struct {
			Revision uint64 `json:"revision"`
		}
		if err := json.Unmarshal(response.Kvs[0].Value, &record); err != nil {
			t.Fatal(err)
		}
		return response.Header.ClusterId, record.Revision
	}
	oldCluster, oldRevision := revision(original)
	restoredCluster, restoredRevision := revision(restored)
	if oldCluster == restoredCluster || oldRevision != 2 || restoredRevision != 1 {
		t.Fatalf("restore did not reproduce an older intent in a new cluster: original %d, restored %d", oldRevision, restoredRevision)
	}
	auditPath := filepath.Join(dir, "audit-restore.json")
	audit := func(intent serveETCD, clusterID uint64) ([]byte, error) {
		t.Helper()
		intent.Root = maintenance.Intent.Root
		writeServeTestJSON(t, auditPath, authorityCheckpointConfig{
			maintenanceConfig: maintenanceConfig{Intent: intent, Recovery: maintenance.Recovery},
			RestoredClusterID: clusterID,
		})
		return exec.CommandContext(ctx, "/tmp/switchyard", "audit-restore", "--config", auditPath).CombinedOutput()
	}
	rejectChanged := func(intent serveETCD, clusterID uint64) {
		t.Helper()
		output, err := audit(intent, clusterID)
		if err == nil || !bytes.Contains(output, []byte(etcd.ErrCheckpointMismatch.Error())) {
			t.Fatalf("audit did not reject changed snapshot bytes: %v", err)
		}
	}
	rejectChanged(restoredConfig, restoredCluster)
	matchingConfig, matching, _, _ := startServeTestEtcd(t, ctx, dir, "matching-intent", sealedSnapshot)
	matchingID, matchingRevision := revision(matching)
	if matchingRevision != oldRevision || matchingID == oldCluster || matchingID == restoredCluster {
		t.Fatal("matching snapshot did not start on a distinct cluster")
	}
	output, err := audit(matchingConfig, matchingID)
	if err != nil || !bytes.Equal(output, record) {
		t.Fatalf("exact restored bytes failed their checkpoint audit: %v", err)
	}
	currentMirror, err := matching.Get(ctx, mirrorPath)
	if err != nil || len(currentMirror.Kvs) != 1 || string(currentMirror.Kvs[0].Value) != "maintenance:"+checkpoint.HeadDigest {
		t.Fatalf("checkpoint audit opened the restored cluster: %v", err)
	}
	if _, err := matching.Put(ctx, witness(27), "tampered"); err != nil {
		t.Fatal(err)
	}
	rejectChanged(matchingConfig, matchingID)
	t.Log("concurrent checkpoint commands recorded one sealed digest; audit accepted exact restored bytes and rejected old and changed snapshots")
	oldCredentials := restoredConfig
	oldCredentials.CertFile, oldCredentials.KeyFile = config.ETCD.CertFile, config.ETCD.KeyFile
	transport, err := etcdClientTLS(oldCredentials)
	if err != nil {
		t.Fatal(err)
	}
	oldClient, err := connectETCD(restoredConfig.Endpoints, transport)
	if err != nil {
		t.Fatal(err)
	}
	defer oldClient.Close()
	restricted, cancel := context.WithTimeout(ctx, 700*time.Millisecond)
	defer cancel()
	if _, err := oldClient.Get(restricted, recordKey); err == nil {
		t.Fatal("restored etcd trusted old writer credentials")
	}
	restart, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	config.ETCD = restoredConfig
	config.HTTPListen = "127.0.0.1:0"
	cfg := filepath.Join(dir, "restore-serve.json")
	writeServeTestJSON(t, cfg, config)
	startupOutput, err := exec.CommandContext(restart, "/tmp/switchyard", "serve", "--config", cfg).CombinedOutput()
	if err == nil || restart.Err() != nil || !bytes.Contains(startupOutput, []byte("recovery authority:")) {
		t.Fatalf("restored endpoint and retired epoch failed to prevent startup: %v", err)
	}
	t.Log("etcdutl restored older intent bytes into a new cluster; old credentials and the retired controller epoch stayed blocked")
}

func serveTestAuthorize(t *testing.T, ctx context.Context, dir, config string, change grantadmin.Change) *exec.Cmd {
	t.Helper()
	path := filepath.Join(dir, change.TenantID+"-"+change.OperationID+".json")
	writeServeTestJSON(t, path, change)
	return exec.CommandContext(ctx, "/tmp/switchyard", "authorize", "--config", config, "--change", path)
}

func runServeTestAuthorize(t *testing.T, ctx context.Context, dir, config string, change grantadmin.Change, revision uint64) {
	t.Helper()
	command := serveTestAuthorize(t, ctx, dir, config, change)
	command.Stderr = os.Stderr
	out, err := command.Output()
	var descriptor domain.AuthSnapshot
	if err != nil || json.Unmarshal(out, &descriptor) != nil || descriptor.PGRevision != revision {
		t.Fatalf("authorization publication for %s failed: %v", change.TenantID, err)
	}
}

func serveTestRevokeGrants(t *testing.T, ctx context.Context, dir, config string, initial grantadmin.Change, intent *clientv3.Client,
	root string, recoveryProcess *os.Process, first, second *http.Client, replay []byte) {
	t.Helper()
	db, err := pgxpool.New(ctx, isolatedBootstrapDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	const faultLock = 38776
	_, err = db.Exec(ctx, `
		CREATE FUNCTION switchyard_identity.test_pause_grant_apply() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF NEW.tenant_id = 'tenant-a' AND NEW.auth_revision = 2 THEN
				PERFORM pg_advisory_xact_lock(38776);
			END IF;
			RETURN NEW;
		END $$;
		CREATE TRIGGER test_pause_grant_apply BEFORE UPDATE OF auth_revision
		ON switchyard_identity.authorization_tenants FOR EACH ROW EXECUTE FUNCTION switchyard_identity.test_pause_grant_apply();`)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := db.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", faultLock); err != nil {
		t.Fatal(err)
	}
	unlock := func() {
		t.Helper()
		if _, err := conn.Exec(ctx, "SELECT pg_advisory_unlock($1)", faultLock); err != nil {
			t.Fatal(err)
		}
	}
	revoke := grantadmin.Change{TenantID: initial.TenantID, OperationID: "revoke-2", ExpectedRevision: 1,
		Commit: []commitpolicy.Grant{}, Read: []policy.Grant{}}
	cmd := serveTestAuthorize(t, ctx, dir, config, revoke)
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		unlock()
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	fenceKey := root + "/tenants/" + base64.RawURLEncoding.EncodeToString([]byte(initial.TenantID)) + "/auth/fence"
	waitServeTest(t, ctx, exited, func() bool {
		row, err := intent.Get(ctx, fenceKey)
		if err != nil || len(row.Kvs) != 1 {
			return false
		}
		var fence domain.AuthFence
		return json.Unmarshal(row.Kvs[0].Value, &fence) == nil && fence.Phase == domain.AuthFenceTransition && fence.Operation.ID == revoke.OperationID
	})
	if code, _ := serveTestRequest(t, ctx, first, http.MethodPost, "/v1/intent:submit", replay, true); code != http.StatusServiceUnavailable {
		t.Fatalf("replay during authorization transition returned %d", code)
	}
	var newSubmission map[string]any
	if err := json.Unmarshal(replay, &newSubmission); err != nil {
		t.Fatal(err)
	}
	delete(newSubmission, "createIfAbsent")
	newSubmission["expectedRevision"], newSubmission["requestId"], newSubmission["idempotencyKey"] = "2", "revoked-request", "revoked-key"
	fresh := []byte(testJSON(t, newSubmission))
	if code, _ := serveTestRequest(t, ctx, second, http.MethodPost, "/v1/intent:submit", fresh, true); code != http.StatusServiceUnavailable {
		t.Fatalf("new submission during authorization transition returned %d", code)
	}
	readPath := "/v1/current-intent?tenantId=tenant-a&resourceId=policy"
	if code, _ := serveTestRequest(t, ctx, second, http.MethodGet, readPath, nil, false); code != http.StatusServiceUnavailable {
		t.Fatalf("read during authorization transition returned %d", code)
	}
	controlPath := "/v1/current-intent?tenantId=tenant-control&resourceId=policy"
	if code, _ := serveTestRequest(t, ctx, second, http.MethodGet, controlPath, nil, false); code != http.StatusOK {
		t.Fatalf("authorization transition interfered with an unrelated tenant: %d", code)
	}
	controlIntent := `{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant-control","defaultAction":{"kind":"block"},"addressGroups":[],"rules":[]}`
	controlUpdate := []byte(testJSON(t, map[string]any{"tenantId": "tenant-control", "resourceId": "policy",
		"expectedRevision": "1", "idempotencyKey": "independent-control-update", "requestId": "independent-control-update",
		"intentJson": base64.StdEncoding.EncodeToString([]byte(controlIntent))}))
	if code, body := serveTestRequest(t, ctx, second, http.MethodPost, "/v1/intent:submit", controlUpdate, true); code != http.StatusOK ||
		!bytes.Contains(body, []byte(`"revision":"2"`)) {
		t.Fatalf("authorization transition interfered with another tenant's write: %d", code)
	}
	if err := cmd.Process.Kill(); err != nil {
		unlock()
		t.Fatal(err)
	}
	if err := <-exited; err == nil || err.Error() != "signal: killed" {
		unlock()
		t.Fatalf("authorization process did not stop at the injected crash: %v", err)
	}
	unlock()
	if code, _ := serveTestRequest(t, ctx, second, http.MethodGet, readPath, nil, false); code != http.StatusServiceUnavailable {
		t.Fatalf("read before recovery returned %d", code)
	}
	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", faultLock); err != nil {
		t.Fatal(err)
	}
	cmd = serveTestAuthorize(t, ctx, dir, config, revoke)
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		unlock()
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	exited = make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	waitServeTest(t, ctx, exited, func() bool {
		var count int
		err := db.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()
			AND wait_event_type = 'Lock' AND query LIKE 'UPDATE switchyard_identity.authorization_tenants SET generation%'`).Scan(&count)
		return err == nil && count == 1
	})
	if err := recoveryProcess.Signal(syscall.SIGSTOP); err != nil {
		unlock()
		t.Fatal(err)
	}
	defer recoveryProcess.Signal(syscall.SIGCONT)
	unlock()
	if err := <-exited; err == nil {
		t.Fatal("authorization publication reported success without the recovery authority")
	}
	var phase string
	if err := db.QueryRow(ctx, `SELECT phase FROM switchyard_identity.authorization_operations
		WHERE tenant_id = $1 AND operation_id = $2`, revoke.TenantID, revoke.OperationID).Scan(&phase); err != nil || phase != "applied" {
		t.Fatalf("publication fault did not leave a committed PostgreSQL change: %s, %v", phase, err)
	}
	if err := recoveryProcess.Signal(syscall.SIGCONT); err != nil {
		t.Fatal(err)
	}
	if code, _ := serveTestRequest(t, ctx, first, http.MethodGet, readPath, nil, false); code != http.StatusServiceUnavailable {
		t.Fatalf("restoring authority without finishing publication returned %d", code)
	}
	// The real operator can lose a successful final response. A fresh process
	// resolving that operation must return the same revocation and stay closed.
	cmd = serveTestAuthorize(t, ctx, dir, config, revoke)
	cmd.Stdout = io.Discard
	if err := cmd.Run(); err != nil {
		t.Fatalf("settling the original revocation failed before discarding its output: %v", err)
	}
	runServeTestAuthorize(t, ctx, dir, config, revoke, 2)
	if code, _ := serveTestRequest(t, ctx, first, http.MethodPost, "/v1/intent:submit", replay, true); code != http.StatusForbidden {
		t.Fatalf("replay under revoked grants returned %d", code)
	}
	if code, _ := serveTestRequest(t, ctx, first, http.MethodPost, "/v1/intent:submit", fresh, true); code != http.StatusForbidden {
		t.Fatalf("new submission under revoked grants returned %d", code)
	}
	if code, _ := serveTestRequest(t, ctx, second, http.MethodGet, readPath, nil, false); code != http.StatusForbidden {
		t.Fatalf("read under revoked grants returned %d", code)
	}
	initial.OperationID, initial.ExpectedRevision = "grant-3", 2
	runServeTestAuthorize(t, ctx, dir, config, initial, 3)
	if code, _ := serveTestRequest(t, ctx, second, http.MethodGet, readPath, nil, false); code != http.StatusOK {
		t.Fatalf("read after explicitly restoring the grant returned %d", code)
	}
	t.Log("revocation closed reads and replay after a killed publisher, authority loss and a discarded success response, while another tenant could read and commit")
}

func serveTestRequest(t *testing.T, ctx context.Context, client *http.Client, method, path string, body []byte, sameOrigin bool) (int, []byte) {
	t.Helper()
	code, data, err := serveTestExchange(ctx, client, method, path, body, sameOrigin)
	if err != nil {
		t.Fatalf("service request failed: %v", err)
	}
	return code, data
}

func serveTestDeniedSessionRead(t *testing.T, ctx context.Context, client *http.Client, path string, want int, reason string) {
	t.Helper()
	code, body := serveTestRequest(t, ctx, client, http.MethodGet, path, nil, false)
	var problem struct {
		Code     int               `json:"code"`
		Reason   string            `json:"reason"`
		Message  string            `json:"message"`
		Metadata map[string]string `json:"metadata"`
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if code != want || decoder.Decode(&problem) != nil || decoder.Decode(new(any)) != io.EOF ||
		problem.Code != want || problem.Reason != reason || len(problem.Metadata) != 0 {
		t.Fatalf("protected read returned HTTP %d (%s), want only HTTP %d (%s)", code, problem.Reason, want, reason)
	}
}

func serveTestExchange(ctx context.Context, client *http.Client, method, path string, body []byte, sameOrigin bool) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, serveTestOrigin+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/json")
	if len(body) != 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	if sameOrigin {
		req.Header.Set("Origin", serveTestOrigin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	response, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	return response.StatusCode, data, err
}

func serveTestConcurrentCommit(t *testing.T, ctx context.Context, first, second *http.Client) {
	t.Helper()
	type result struct {
		status int
		err    error
	}
	start := make(chan struct{})
	results := make(chan result, 2)
	for i, client := range []*http.Client{first, second} {
		draft := fmt.Sprintf(`{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant-a","rules":[],"addressGroups":[],"defaultAction":{"kind":"route","egress":"egress-%d"}}`, i)
		body := []byte(testJSON(t, map[string]any{
			"tenantId": "tenant-a", "resourceId": "policy", "requestId": fmt.Sprintf("edit-%d", i),
			"idempotencyKey": fmt.Sprintf("edit-key-%d", i), "expectedRevision": "1", "intentJson": base64.StdEncoding.EncodeToString([]byte(draft)),
		}))
		go func() {
			<-start
			code, _, err := serveTestExchange(ctx, client, http.MethodPost, "/v1/intent:submit", body, true)
			results <- result{status: code, err: err}
		}()
	}
	close(start)
	seen := map[int]int{}
	for i := 0; i < 2; i++ {
		result := <-results
		if result.err != nil {
			t.Fatal(result.err)
		}
		seen[result.status]++
	}
	if seen[http.StatusOK] != 1 || seen[http.StatusConflict] != 1 {
		t.Fatalf("parallel edits wanted one commit and one CAS conflict, got %v", seen)
	}
	code, body := serveTestRequest(t, ctx, second, http.MethodGet, "/v1/current-intent?tenantId=tenant-a&resourceId=policy", nil, false)
	var record struct {
		Revision string `json:"revision"`
	}
	if code != http.StatusOK || json.Unmarshal(body, &record) != nil || record.Revision != "2" {
		t.Fatalf("two concurrent edits should leave exactly one new revision: status %d", code)
	}
	t.Log("two actual replica submissions raced on revision 1; one committed and one returned 409")
}

type serveTestRelay struct {
	listener net.Listener
	mu       sync.Mutex
	blocked  bool
	target   string
	active   map[net.Conn]struct{}
}

func startServeTestRelay(t *testing.T) *serveTestRelay {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	relay := &serveTestRelay{listener: listener, target: "127.0.0.1:4433", active: make(map[net.Conn]struct{})}
	t.Cleanup(func() {
		_ = listener.Close()
		relay.setBlocked(true)
	})
	go func() {
		for {
			in, err := listener.Accept()
			if err != nil {
				return
			}
			go relay.forward(in)
		}
	}()
	return relay
}

func (r *serveTestRelay) setBlocked(blocked bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.blocked = blocked
	if blocked {
		for conn := range r.active {
			_ = conn.Close()
		}
	}
}

func (r *serveTestRelay) replaceTarget(target string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.target = target
	for conn := range r.active {
		_ = conn.Close()
	}
}

func (r *serveTestRelay) forward(in net.Conn) {
	defer in.Close()
	r.mu.Lock()
	target, blocked := r.target, r.blocked
	r.mu.Unlock()
	if blocked {
		return
	}
	out, err := net.DialTimeout("tcp", target, time.Second)
	if err != nil {
		return
	}
	defer out.Close()
	r.mu.Lock()
	if r.blocked || r.target != target {
		r.mu.Unlock()
		return
	}
	r.active[in], r.active[out] = struct{}{}, struct{}{}
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.active, in)
		delete(r.active, out)
		r.mu.Unlock()
	}()
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(out, in)
		_ = out.Close()
		close(done)
	}()
	_, _ = io.Copy(in, out)
	_ = in.Close()
	<-done
}

func serveTestLoginFlow(t *testing.T, ctx context.Context, client *http.Client) (string, string) {
	t.Helper()
	return serveTestFlow(t, ctx, client, "/self-service/login")
}

func serveTestFlow(t *testing.T, ctx context.Context, client *http.Client, flowPath string) (string, string) {
	t.Helper()
	status, body := serveTestRequest(t, ctx, client, http.MethodGet, flowPath+"/browser", nil, false)
	var flow struct {
		UI struct {
			Action string `json:"action"`
			Nodes  []struct {
				Attributes struct {
					Name  string          `json:"name"`
					Value json.RawMessage `json:"value"`
				} `json:"attributes"`
			} `json:"nodes"`
		} `json:"ui"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &flow) != nil {
		t.Fatalf("%s flow returned %d", flowPath, status)
	}
	action, err := url.Parse(flow.UI.Action)
	if err != nil || action.Scheme+"://"+action.Host != serveTestOrigin || action.Path != flowPath {
		t.Fatal("unexpected flow submit origin or path")
	}
	for _, node := range flow.UI.Nodes {
		var token string
		if node.Attributes.Name == "csrf_token" && json.Unmarshal(node.Attributes.Value, &token) == nil && token != "" {
			return action.RequestURI(), token
		}
	}
	t.Fatal("browser flow lacks CSRF token")
	return "", ""
}

func serveTestClient(t *testing.T, address string, pem []byte, jar *cookiejar.Jar) *http.Client {
	t.Helper()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		t.Fatal("invalid local browser CA")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, address)
		}}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Jar: jar, Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

type serveTestReplica struct {
	*os.Process
	done <-chan struct{}
}

func startServeTestReplica(t *testing.T, ctx context.Context, dir string, config serveConfig, address string) serveTestReplica {
	t.Helper()
	config.HTTPListen = address
	file := filepath.Join(dir, "serve-"+strings.ReplaceAll(address, ":", "-")+".json")
	writeServeTestJSON(t, file, config)
	component := componentAll
	if config.Compiler != nil {
		component = componentAPI
	}
	cmd := exec.CommandContext(ctx, "/tmp/switchyard", "serve", "--component", string(component), "--config", file)
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	done := make(chan struct{})
	go func() {
		exited <- cmd.Wait()
		close(done)
	}()
	t.Cleanup(func() { _ = cmd.Process.Signal(syscall.SIGTERM) })
	waitServeTest(t, ctx, exited, func() bool {
		var conn net.Conn
		var err error
		if personalEmptyNetworkFixture() {
			// Test-only listener with a disposable certificate. The
			// browser and API checks still verify the fixture's CA.
			conn, err = tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", address,
				&tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true})
		} else {
			conn, err = net.DialTimeout("tcp", address, 200*time.Millisecond)
		}
		if err == nil {
			_ = conn.Close()
		}
		return err == nil
	})
	return serveTestReplica{Process: cmd.Process, done: done}
}

func startServeTestEtcd(t *testing.T, ctx context.Context, dir, label, snapshotPath string) (serveETCD, *clientv3.Client, string, *os.Process) {
	t.Helper()
	return startServeTestEtcdAs(t, ctx, dir, label, snapshotPath, label+"-client")
}

func startServeTestEtcdAs(t *testing.T, ctx context.Context, dir, label, snapshotPath, clientIdentity string) (serveETCD, *clientv3.Client, string, *os.Process) {
	t.Helper()
	ca, serverCert, serverKey, peerDigest, cert, key := serveTestTLSAs(t, dir, label, clientIdentity)
	reserveAddress := func() net.Listener {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = listener.Close() })
		return listener
	}
	// Keep both reservations until launch so the second ephemeral allocation
	// cannot reuse the client port for the peer listener.
	clientPort, peerPort := reserveAddress(), reserveAddress()
	endpoint, peer := "https://"+clientPort.Addr().String(), "http://"+peerPort.Addr().String()
	listeners := endpoint
	if routedMultiServeMode(os.Getenv("SWITCHYARD_SERVE_TEST_MODE")) {
		listeners += "," + secondRouterEndpoint(endpoint)
	}
	dataDir := filepath.Join(dir, label+"-data")
	if meshConsoleFixture() || personalEmptyNetworkFixture() {
		// Two isolated etcd instances need consistent transaction latency for
		// short-lived stage evidence. Their test data has no restart contract.
		var err error
		dataDir, err = os.MkdirTemp("/dev/shm", "switchyard-mesh-"+label+"-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dataDir) })
	}
	if snapshotPath != "" {
		restore := exec.CommandContext(ctx, "/tmp/etcdutl", "snapshot", "restore", snapshotPath, "--name="+label,
			"--initial-cluster="+label+"="+peer, "--initial-advertise-peer-urls="+peer, "--initial-cluster-token="+label, "--data-dir="+dataDir)
		restore.Stderr = os.Stderr
		if err := restore.Run(); err != nil {
			t.Fatalf("cannot restore disposable etcd snapshot: %v", err)
		}
	}
	cmd := exec.CommandContext(ctx, "/tmp/etcd", "--name="+label, "--data-dir="+dataDir,
		"--listen-client-urls="+listeners, "--advertise-client-urls="+endpoint,
		"--listen-peer-urls="+peer, "--initial-advertise-peer-urls="+peer,
		"--initial-cluster="+label+"="+peer, "--initial-cluster-token="+label,
		"--trusted-ca-file="+ca, "--client-cert-auth=true", "--cert-file="+serverCert, "--key-file="+serverKey, "--log-level=error")
	cmd.Stderr = os.Stderr
	if err := errors.Join(clientPort.Close(), peerPort.Close()); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	pem, err := os.ReadFile(ca)
	if err != nil {
		t.Fatal(err)
	}
	config := serveETCD{Endpoints: []string{endpoint}, CAPEM: string(pem), CertFile: cert, KeyFile: key}
	transport, err := etcdClientTLS(config)
	if err != nil {
		t.Fatal(err)
	}
	client, err := connectETCD(config.Endpoints, transport)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	waitServeTest(t, ctx, exited, func() bool {
		check, cancel := context.WithTimeout(ctx, 400*time.Millisecond)
		defer cancel()
		_, err := client.Get(check, "/fixture")
		return err == nil
	})
	if personalEmptyNetworkFixture() {
		check, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		status, err := client.Status(check, endpoint)
		if err != nil {
			t.Fatalf("personal network etcd %s status: %v", label, err)
		}
		if _, err := client.Txn(check).Then(clientv3.OpGet("/fixture")).Commit(); err != nil {
			t.Fatalf("personal network etcd %s transaction: %v", label, err)
		}
		t.Logf("personal network etcd %s healthy: version=%s leader=%x databaseBytes=%d storage=%s",
			label, status.Version, status.Leader, status.DbSize, dataDir)
	}
	return config, client, peerDigest, cmd.Process
}

func waitServeTest(t *testing.T, ctx context.Context, exited <-chan error, ready func() bool) {
	t.Helper()
	waitServeTestWithin(t, ctx, exited, 12*time.Second, "isolated service readiness", ready)
}

func waitServeTestWithin(t *testing.T, ctx context.Context, exited <-chan error, wait time.Duration, observation string, ready func() bool) {
	t.Helper()
	ticker := time.NewTicker(75 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	for {
		if ready() {
			return
		}
		select {
		case err := <-exited:
			t.Fatalf("isolated service exited: %v", err)
		case <-ticker.C:
		case <-deadline.C:
			t.Fatalf("timed out waiting for %s", observation)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
}

func serveTestTLS(t *testing.T, dir, label string) (caPath, serverCert, serverKey, peerDigest, clientCert, clientKey string) {
	t.Helper()
	return serveTestTLSAs(t, dir, label, label+"-client")
}

func serveTestTLSAs(t *testing.T, dir, label, clientIdentity string) (caPath, serverCert, serverKey, peerDigest, clientCert, clientKey string) {
	t.Helper()
	caPublic, caPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	certificateLifetime := time.Hour
	if consoleDebugMode() {
		certificateLifetime = 31 * 24 * time.Hour
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: label + " CA"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(certificateLifetime), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, caPublic, caPrivate)
	if err != nil {
		t.Fatal(err)
	}
	caPath = filepath.Join(dir, label+"-ca.pem")
	writeServeTestFile(t, caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	mode := os.Getenv("SWITCHYARD_SERVE_TEST_MODE")
	issue := func(role, commonName string, serial int64, usage ...x509.ExtKeyUsage) (string, string, string) {
		t.Helper()
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		subject := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: commonName},
			NotBefore: now.Add(-time.Minute), NotAfter: now.Add(certificateLifetime), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: usage,
			IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
		if role == "server" && routedMultiServeMode(mode) {
			subject.IPAddresses = append(subject.IPAddresses, net.ParseIP(routedWorkControlAddress))
		}
		if role == "server" && (mode == pfLiveServeMode || mode == openWrtLiveServeMode || wireGuardLiveMode(mode) || mode == mixedNativeMode || mode == inventoryOpenWrtServeMode || mode == inventoryOPNsenseServeMode || personalNetworkFixture()) {
			subject.IPAddresses = append(subject.IPAddresses, net.IPv4(10, 0, 2, 2))
		}
		cert, err := x509.CreateCertificate(rand.Reader, subject, ca, public, caPrivate)
		if err != nil {
			t.Fatal(err)
		}
		key, err := x509.MarshalPKCS8PrivateKey(private)
		if err != nil {
			t.Fatal(err)
		}
		certPath, keyPath := filepath.Join(dir, label+"-"+role+".pem"), filepath.Join(dir, label+"-"+role+"-key.pem")
		writeServeTestFile(t, certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}))
		writeServeTestFile(t, keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
		parsed, err := x509.ParseCertificate(cert)
		if err != nil {
			t.Fatal(err)
		}
		return certPath, keyPath, serveTestDigest(parsed.RawSubjectPublicKeyInfo)
	}
	serverCert, serverKey, peerDigest = issue("server", label+"-server", 2, x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth)
	clientCert, clientKey, _ = issue("client", clientIdentity, 3, x509.ExtKeyUsageClientAuth)
	if nativeServeMode(mode) || mode == "serve-routed-authority" || mode == "serve-opnsense-release" || mode == pfLiveServeMode || openWrtServeMode(mode) || mixedServeMode(mode) ||
		wireGuardServeMode(mode) || routedNativeServeMode(mode) || nativeInventoryServeMode(mode) || mode == roleBindingNativeMode || personalNetworkFixture() || meshConsoleFixture() {
		issue("node", strings.TrimSuffix(clientIdentity, "-client")+"-node", 4, x509.ExtKeyUsageClientAuth)
	}
	if routedMultiServeMode(mode) {
		issue("node-second", label+"-node-second", 6, x509.ExtKeyUsageClientAuth)
	}
	if nativeServeMode(mode) || mode == mixedTakeoverMode || mixedNativeTakeover() {
		issue("runtime", label+"-runtime", 5, x509.ExtKeyUsageClientAuth)
	}
	return
}

func serveTestDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func testJSON(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func writeServeTestFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(fmt.Errorf("create isolated file: %w", err))
	}
}

func writeServeTestJSON(t *testing.T, path string, value any) {
	t.Helper()
	writeServeTestFile(t, path, []byte(testJSON(t, value)))
}
