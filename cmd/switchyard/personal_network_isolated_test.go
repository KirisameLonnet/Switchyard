//go:build switchyard_isolated_test

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"switchyard/internal/auth/commitpolicy"
	"switchyard/internal/auth/grantadmin"
	"switchyard/internal/auth/policy"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

func personalNetworkFixture() bool {
	return os.Getenv("SWITCHYARD_PERSONAL_NETWORK") == "1" && consoleDebugMode()
}

func personalEmptyNetworkFixture() bool {
	return personalNetworkFixture() && os.Getenv("SWITCHYARD_PERSONAL_EMPTY_START") == "1"
}

func personalFixtureNodePort(t *testing.T, original int) string {
	t.Helper()
	offset := 0
	if configured := os.Getenv("SWITCHYARD_PERSONAL_PORT_OFFSET"); configured != "" {
		value, err := strconv.Atoi(configured)
		if err != nil || value < 0 || value > 1000 {
			t.Fatal("invalid personal GNS3 private port offset")
		}
		offset = value
	}
	return strconv.Itoa(original + offset)
}

func personalNetworkEnrollment(t *testing.T, dir string) *serveNodeEnrollment {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Isolated GNS3 node enrollment"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(31 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	certificate, err := x509.CreateCertificate(rand.Reader, ca, ca, public, private)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(private)
	clear(private)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	certPath, keyPath := filepath.Join(dir, "node-enrollment-ca.pem"), filepath.Join(dir, "node-enrollment-ca-key.pem")
	writeServeTestFile(t, certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate}))
	writeServeTestFile(t, keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
	return &serveNodeEnrollment{CACertFile: certPath, CAKeyFile: keyPath, InventoryEndpoint: net.JoinHostPort("10.0.2.2", personalFixtureNodePort(t, 18557))}
}

func serveTestEmptyPersonalNetwork(t *testing.T, ctx context.Context, config serveConfig, intent *clientv3.Client) {
	t.Helper()
	prefix := config.ETCD.Root + "/tenants/"
	keys, err := intent.Get(ctx, prefix, clientv3.WithPrefix(), clientv3.WithKeysOnly())
	if err != nil {
		t.Fatal(err)
	}
	tenant := prefix + base64.RawURLEncoding.EncodeToString([]byte("tenant-a")) + "/"
	for _, row := range keys.Kvs {
		if !strings.HasPrefix(string(row.Key), tenant+"auth/") {
			t.Fatal("empty GNS3 fixture contains tenant data outside initial authorization")
		}
	}
	fixture := "/tmp/personal-network-fixture"
	if err := os.Mkdir(fixture, 0700); err != nil {
		t.Fatal(err)
	}
	writePersonalNetworkPorts(t, fixture, config)
	writeServeTestJSON(t, "/tmp/inventory-console-data.json", map[string]any{
		"mode": "empty-personal-network", "tenantId": "tenant-a", "authorityRevision": keys.Header.Revision,
		"initialAuthorizationKeys": keys.Count, "tenantDataKeys": 0,
	})
	holdConsoleDebug(t, ctx)
}

func writePersonalNetworkPorts(t *testing.T, fixture string, config serveConfig) {
	t.Helper()
	ports := map[string]string{"inventory": config.GRPC.Inventory, "work": config.GRPC.Work}
	for label, etcdConfig := range map[string]serveETCD{"intent": config.ETCD, "recovery": config.Recovery.ETCD} {
		u, err := url.Parse(etcdConfig.Endpoints[0])
		if err != nil {
			t.Fatal(err)
		}
		ports[label] = u.Host
	}
	writeServeTestJSON(t, filepath.Join(fixture, "ports.json"), ports)
}

// Infrastructure-only provisioning: all observations must subsequently come
// from the real GNS3 appliances through the shipped signed mTLS reporter.
func serveTestPersonalNetwork(t *testing.T, ctx context.Context, dir, operator string, config serveConfig, authority, intent *clientv3.Client, serverPEM []byte, machines serveTestMachineCertificates, initial map[string]grantadmin.Change, actor string, key, otherKey ed25519.PrivateKey) {
	t.Helper()
	scopes := []domain.NodeRecoveryScope{inventoryNativeScope, inventoryConsoleOtherScope()}
	change := initial["tenant-a"]
	change.OperationID = "personal-network-grants"
	change.ExpectedRevision = 1
	principals := []string{actor, "mtls:v1:" + serveTestDigest(machines.authorized.Certificate[0]), "mtls:v1:" + serveTestDigest(machines.unassigned.Certificate[0])}
	for _, principal := range principals {
		change.Read = append(change.Read, policy.Grant{Actor: principal, Resource: "tenant-a", Operation: domain.AuthOperationInventoryNodeList})
		for _, scope := range scopes {
			for _, operation := range []string{domain.AuthOperationInventoryInterfaceList, domain.AuthOperationInventorySubjectList, domain.AuthOperationInventoryObservationRead, domain.AuthOperationInventoryClientList} {
				change.Read = append(change.Read, policy.Grant{Actor: principal, Resource: scope.NodeID, Operation: operation})
			}
		}
	}
	for _, operation := range []string{controller.WorkReadOperation, controller.WorkListOperation, controller.WorkArtifactReadOperation, domain.AuthOperationInventoryEgressList} {
		change.Read = append(change.Read, policy.Grant{Actor: actor, Resource: "policy", Operation: operation})
	}
	for _, scope := range scopes {
		change.Read = append(change.Read,
			policy.Grant{Actor: actor, Resource: scope.NodeID, Operation: domain.AuthOperationAuditList},
			policy.Grant{Actor: actor, Resource: scope.NodeID, Operation: domain.AuthOperationAuditGet})
		change.Commit = append(change.Commit, commitpolicy.Grant{Actor: actor, Resource: scope.NodeID, Operation: domain.AuthOperationInventoryConfirm})
		change.Commit = append(change.Commit, commitpolicy.Grant{Actor: actor, Resource: scope.NodeID, Operation: domain.AuthOperationInventoryRegisterClient})
		change.Commit = append(change.Commit, commitpolicy.Grant{Actor: actor, Resource: scope.NodeID, Operation: domain.AuthOperationInventoryRenameSubject})
	}
	change.Commit = append(change.Commit, commitpolicy.Grant{Actor: actor, Resource: "tenant-a", Operation: domain.AuthOperationNodeEnrollment},
		commitpolicy.Grant{Actor: actor, Resource: "tenant-a", Operation: domain.AuthOperationTenantManage},
		commitpolicy.Grant{Actor: actor, Resource: "company-policy", Operation: controller.CommitIntentOperation})
	for _, operation := range []string{domain.AuthOperationIntentRead, controller.WorkReadOperation, controller.WorkListOperation, controller.WorkArtifactReadOperation, domain.AuthOperationInventoryEgressList} {
		change.Read = append(change.Read, policy.Grant{Actor: actor, Resource: "company-policy", Operation: operation})
	}
	runServeTestAuthorize(t, ctx, dir, operator, change, 2)
	serveTestNodeACL(t, ctx, authority, "recovery", config.Recovery.HeadKey, config.Recovery.HeadKey+"/epochs/"+base64.RawURLEncoding.EncodeToString([]byte(config.Recovery.Epoch)))
	serveTestNodeACL(t, ctx, intent, "intent", config.ETCD.Root+"/authority/writer-head")
	// Dedicated lab node credentials read only the two lab scopes and the
	// explicitly selected policy resource, never unrelated tenant resources.
	encode := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	resourcePrefix := config.ETCD.Root + "/tenants/" + encode("tenant-a") + "/resources/"
	prefixes := []string{resourcePrefix + encode("policy"), resourcePrefix + encode("company-policy")}
	for _, scope := range scopes {
		prefixes = append(prefixes, config.ETCD.Root+"/tenants/"+encode(scope.TenantID)+"/nodes/"+encode(scope.NodeID)+"/namespaces/"+encode(scope.NamespaceID))
	}
	for _, prefix := range prefixes {
		if _, err := intent.RoleGrantPermission(ctx, "fixture-node", prefix, clientv3.GetPrefixRangeEnd(prefix), clientv3.PermissionType(clientv3.PermRead)); err != nil {
			t.Fatal(err)
		}
	}
	// Operation reservations are tenant-scoped immutable references. The lab
	// operator authorizes only this exact operation name.
	operation := config.ETCD.Root + "/tenants/" + encode("tenant-a") + "/block-operations/" + encode("personal-wrt-policy-v1")
	if _, err := intent.RoleGrantPermission(ctx, "fixture-node", operation, "", clientv3.PermissionType(clientv3.PermRead)); err != nil {
		t.Fatal(err)
	}
	fixture := "/tmp/personal-network-fixture"
	if err := os.MkdirAll(fixture, 0700); err != nil {
		t.Fatal(err)
	}
	writeServeTestJSON(t, filepath.Join(fixture, "operator.json"), blockAuthorityConfig{Intent: config.ETCD, Recovery: config.Recovery})
	writeServeTestJSON(t, filepath.Join(fixture, "authority-summary.json"), map[string]any{"epoch": config.Recovery.Epoch, "root": config.ETCD.Root})
	writePersonalNetworkPorts(t, fixture, config)
	for index, name := range []string{"openwrt", "opnsense"} {
		target := filepath.Join(fixture, name)
		if err := os.Mkdir(target, 0700); err != nil {
			t.Fatal(err)
		}
		remote := "/etc/switchyard/personal/" + name
		if index == 1 {
			remote = "/conf/switchyard/personal/" + name
		}
		journal := filepath.Join(remote, "journal-"+serveTestDigest(serverPEM))
		writeServeTestFile(t, filepath.Join(target, "journal-directory"), []byte(journal))
		nodeClient := func(label string, source serveETCD, port string) serveETCD {
			for _, suffix := range []string{"-node.pem", "-node-key.pem"} {
				raw, err := os.ReadFile(filepath.Join(dir, label+suffix))
				if err != nil {
					t.Fatal(err)
				}
				writeServeTestFile(t, filepath.Join(target, label+suffix), raw)
			}
			source.CertFile = filepath.Join(remote, label+"-node.pem")
			source.KeyFile = filepath.Join(remote, label+"-node-key.pem")
			source.Endpoints = []string{"https://" + net.JoinHostPort("10.0.2.2", port)}
			return source
		}
		nodeAuthority := blockAuthorityConfig{Intent: nodeClient("intent", config.ETCD, personalFixtureNodePort(t, 18979)), Recovery: config.Recovery}
		nodeAuthority.Recovery.ETCD = nodeClient("recovery", config.Recovery.ETCD, personalFixtureNodePort(t, 18980))
		certificate, signing := machines.authorized, key
		if index == 1 {
			certificate, signing = machines.unassigned, otherKey
		}
		der, err := x509.MarshalPKCS8PrivateKey(certificate.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		writeServeTestFile(t, filepath.Join(target, "machine.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]}))
		writeServeTestFile(t, filepath.Join(target, "machine-key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
		clear(der)
		writeServeTestFile(t, filepath.Join(target, "inventory.seed"), signing.Seed())
		writeServeTestJSON(t, filepath.Join(target, "receipt.json"), nodeReceiptEndpoint{Address: net.JoinHostPort("10.0.2.2", personalFixtureNodePort(t, 18555)), CAPEM: string(serverPEM), CertFile: filepath.Join(remote, "machine.pem"), KeyFile: filepath.Join(remote, "machine-key.pem"), ServerName: "127.0.0.1"})
		if index == 0 {
			block, _ := pem.Decode(serverPEM)
			if block == nil {
				t.Fatal("missing management TLS certificate")
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			writeServeTestJSON(t, filepath.Join(target, "management.json"), map[string]any{"networkInterface": "management", "source": netip.MustParseAddr("10.0.2.15"), "endpoint": netip.MustParseAddrPort(net.JoinHostPort("10.0.2.2", personalFixtureNodePort(t, 18555))), "tlsName": "127.0.0.1", "caPem": string(serverPEM), "peerKeySha256": serveTestDigest(cert.RawSubjectPublicKeyInfo)})
			writeServeTestJSON(t, filepath.Join(target, "policy-node.json"), nodeOpenWrtConfig{Authority: nodeAuthority, Scope: scopes[index], Lease: domain.OpenWrtForwardLease{LeaseID: "personal_lan", NetworkInterface: "lan"}, OperationID: "personal-wrt-policy-v1", TargetRevision: 1})
		}

		for _, point := range []string{"lan", "wireguard"} {
			device := "eth2"
			if point == "wireguard" {
				device = "wg_clients"
			}
			collector := json.RawMessage(testJSON(t, map[string]any{"namespaceDevice": 1, "namespaceInode": 1, "clientInterfaces": []string{device}}))
			if index == 1 {
				device = "vtnet2"
				if point == "wireguard" {
					device = "wg1"
				}
				collector = json.RawMessage(testJSON(t, map[string]any{"expectedJailId": 0, "clientInterfaces": []string{device}}))
			}
			writeServeTestJSON(t, filepath.Join(target, point+".json"), nodeInventoryConfig{Authority: nodeAuthority, Scope: domain.InventoryObservationScope{NodeRecoveryScope: scopes[index], IngressPointID: point}, SourceKey: "native", Receiver: nodeReceiptEndpoint{Address: net.JoinHostPort("10.0.2.2", personalFixtureNodePort(t, 18557)), CAPEM: string(serverPEM), CertFile: filepath.Join(remote, "machine.pem"), KeyFile: filepath.Join(remote, "machine-key.pem"), ServerName: "127.0.0.1"}, JournalDirectory: journal, Collector: collector})
		}
	}
	writeServeTestJSON(t, "/tmp/inventory-console-data.json", map[string]any{"first": scopes[0], "second": scopes[1], "points": []string{"lan", "wireguard"}, "mode": "native-personal-network"})
	holdConsoleDebug(t, ctx)
}
