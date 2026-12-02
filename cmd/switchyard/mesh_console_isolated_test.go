//go:build switchyard_isolated_test

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/auth/commitpolicy"
	"switchyard/internal/auth/grantadmin"
	"switchyard/internal/auth/policy"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/work"
)

func meshConsoleFixture() bool {
	return os.Getenv("SWITCHYARD_MESH_CONSOLE") == "1" && os.Getenv("SWITCHYARD_SERVE_TEST_MODE") == inventoryConsoleMode
}

func meshConsoleScopes() []domain.NodeRecoveryScope {
	return []domain.NodeRecoveryScope{
		{TenantID: "tenant-a", NodeID: "a", NamespaceID: "mesh"},
		{TenantID: "tenant-a", NodeID: "b", NamespaceID: "mesh"},
	}
}

func newMeshConsoleSigners(t *testing.T) ([]ed25519.PrivateKey, []domain.NodeRecoverySigner) {
	t.Helper()
	var keys []ed25519.PrivateKey
	var signers []domain.NodeRecoverySigner
	for _, scope := range meshConsoleScopes() {
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, private)
		signers = append(signers, domain.NodeRecoverySigner{Scope: scope, PublicKey: base64.RawURLEncoding.EncodeToString(public)})
	}
	return keys, signers
}

func meshConsoleCertificates(machines serveTestMachineCertificates) []tls.Certificate {
	return []tls.Certificate{machines.authorized, machines.unassigned}
}

func meshConsoleReceiptNodes(machines serveTestMachineCertificates) []work.RoutedReceiptPrincipal {
	scopes := meshConsoleScopes()
	var result []work.RoutedReceiptPrincipal
	for i, certificate := range meshConsoleCertificates(machines) {
		result = append(result, work.RoutedReceiptPrincipal{CertificateSHA256: serveTestDigest(certificate.Certificate[0]), Scope: scopes[i]})
	}
	return result
}

// Provision only scoped credentials and the laboratory authority. Native
// inventory, device registrations, and policy contents arrive later.
func serveTestMeshConsole(t *testing.T, ctx context.Context, dir, operator string, config serveConfig,
	authority, intent *clientv3.Client, serverPEM []byte, machines serveTestMachineCertificates, grants grantadmin.Change,
	actor string, signing []ed25519.PrivateKey,
) {
	t.Helper()
	const tenant, resource = "tenant-a", "policy"
	grants.OperationID, grants.ExpectedRevision = "mesh-console-grants", 1
	grants.Read = append(grants.Read, policy.Grant{Actor: actor, Resource: tenant, Operation: domain.AuthOperationInventoryNodeList})
	grants.Commit = append(grants.Commit, commitpolicy.Grant{Actor: actor, Resource: tenant, Operation: domain.AuthOperationTenantManage})
	grants.Commit = append(grants.Commit, commitpolicy.Grant{Actor: actor, Resource: tenant, Operation: domain.AuthOperationNodeEnrollment})
	for _, operation := range []string{controller.WorkReadOperation, controller.WorkListOperation, controller.WorkArtifactReadOperation, domain.AuthOperationInventoryEgressList} {
		grants.Read = append(grants.Read, policy.Grant{Actor: actor, Resource: resource, Operation: operation})
	}
	scopes := meshConsoleScopes()
	for _, scope := range scopes {
		for _, operation := range []string{domain.AuthOperationInventoryInterfaceList, domain.AuthOperationInventorySubjectList,
			domain.AuthOperationInventoryObservationRead, domain.AuthOperationInventoryClientList} {
			grants.Read = append(grants.Read, policy.Grant{Actor: actor, Resource: scope.NodeID, Operation: operation})
		}
		for _, operation := range []string{domain.AuthOperationInventoryConfirm, domain.AuthOperationInventoryRegisterClient} {
			grants.Commit = append(grants.Commit, commitpolicy.Grant{Actor: actor, Resource: scope.NodeID, Operation: operation})
		}
	}
	runServeTestAuthorize(t, ctx, dir, operator, grants, 2)
	encode := base64.RawURLEncoding.EncodeToString
	serveTestNodeACL(t, ctx, authority, "recovery", config.Recovery.HeadKey, config.Recovery.HeadKey+"/epochs/"+encode([]byte(config.Recovery.Epoch)))
	serveTestNodeACL(t, ctx, intent, "intent", config.ETCD.Root+"/authority/writer-head")

	fixture := "/tmp/mesh-console-fixture"
	if err := os.Mkdir(fixture, 0700); err != nil {
		t.Fatal(err)
	}
	writeServeTestJSON(t, filepath.Join(fixture, "operator.json"), blockAuthorityConfig{Intent: config.ETCD, Recovery: config.Recovery})
	ports := map[string]string{"inventory": config.GRPC.Inventory, "work": config.GRPC.Work}
	for service, cfg := range map[string]serveETCD{"intent": config.ETCD, "recovery": config.Recovery.ETCD} {
		target, err := url.Parse(cfg.Endpoints[0])
		if err != nil {
			t.Fatal(err)
		}
		ports[service] = target.Host
		for _, suffix := range []string{"-node.pem", "-node-key.pem"} {
			key, err := os.ReadFile(filepath.Join(dir, service+suffix))
			if err != nil {
				t.Fatal(err)
			}
			writeServeTestFile(t, filepath.Join(fixture, service+suffix), key)
			clear(key)
		}
	}
	nodeAuthority := blockAuthorityConfig{Intent: config.ETCD, Recovery: config.Recovery}
	for key, client := range map[string]*serveETCD{"intent": &nodeAuthority.Intent, "recovery": &nodeAuthority.Recovery.ETCD} {
		client.CertFile = filepath.Join(fixture, key+"-node.pem")
		client.KeyFile = filepath.Join(fixture, key+"-node-key.pem")
	}
	writeServeTestJSON(t, filepath.Join(fixture, "node-authority.json"), nodeAuthority)
	writeServeTestJSON(t, filepath.Join(fixture, "ports.json"), ports)
	if err := os.Mkdir(filepath.Join(fixture, "c"), 0700); err != nil {
		t.Fatal(err)
	}

	for index, cert := range meshConsoleCertificates(machines) {
		nodeDir := filepath.Join(fixture, scopes[index].NodeID)
		if err := os.Mkdir(nodeDir, 0700); err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		writeServeTestFile(t, filepath.Join(nodeDir, "machine.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}))
		writeServeTestFile(t, filepath.Join(nodeDir, "machine-key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
		clear(der)
		writeServeTestFile(t, filepath.Join(nodeDir, "signing.seed"), signing[index].Seed())
		writeServeTestJSON(t, filepath.Join(nodeDir, "scope.json"), scopes[index])
		writeServeTestFile(t, filepath.Join(nodeDir, "server.pem"), serverPEM)
	}
	writeServeTestFile(t, "/tmp/console-ready", []byte("ready\n"))
	waitServeFixtureMarker(t, ctx, "/tmp/console-done")
}

func waitServeFixtureMarker(t *testing.T, ctx context.Context, path string) {
	t.Helper()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		if _, err := os.Stat(path); err == nil {
			return
		}
		select {
		case <-tick.C:
		case <-ctx.Done():
			t.Fatal("mesh console acceptance did not finish")
		}
	}
}
