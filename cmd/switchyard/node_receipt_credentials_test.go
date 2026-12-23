//go:build linux || freebsd

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/auth/clientmtls"
	"switchyard/internal/domain"
	"switchyard/internal/service/work"
)

type receiptWriterStub struct{ work.RoutedReceiptWriter }

func (receiptWriterStub) RecordOPNsenseInstallation(context.Context, domain.SignedOPNsenseInstallation) error {
	return nil
}

type receiptQueryStub struct{ work.Query }

type enrollmentRegistryStub struct {
	mu      sync.Mutex
	records map[string]domain.NodeEnrollment
	seen    map[string]bool
}

func (r *enrollmentRegistryStub) set(digest string, record domain.NodeEnrollment) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.records[digest] = record
}

func (r *enrollmentRegistryStub) saw(digest string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.seen[digest]
}

func (r *enrollmentRegistryStub) lookup(_ context.Context, digest string) (domain.NodeEnrollment, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seen[digest] = true
	record, ok := r.records[digest]
	if !ok {
		return domain.NodeEnrollment{}, domain.ErrNodeEnrollmentDenied
	}
	return record, nil
}

func testCertificateDigest(t *testing.T, certificate enrolledTestCertificate) (string, []byte) {
	t.Helper()
	block, _ := pem.Decode(certificate.pem)
	if block == nil {
		t.Fatal("invalid test certificate")
	}
	sum := sha256.Sum256(block.Bytes)
	return hex.EncodeToString(sum[:]), block.Bytes
}

func writeTestEnrollment(t *testing.T, directory string, certificate enrolledTestCertificate) {
	t.Helper()
	credential, err := protojson.Marshal(&v1.NodeCredential{CertificatePem: string(certificate.pem)})
	if err != nil {
		t.Fatal(err)
	}
	if err := saveEnrollmentState(directory, localEnrollmentState{Credential: credential, TLSPrivateKey: certificate.key}); err != nil {
		t.Fatal(err)
	}
}

func writeTestKeyPair(t *testing.T, certFile, keyFile string, certificate enrolledTestCertificate) {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(ed25519.PrivateKey(certificate.key))
	if err != nil {
		t.Fatal(err)
	}
	for path, raw := range map[string][]byte{certFile: certificate.pem, keyFile: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})} {
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

// startReceiptTestServer runs a Work listener whose configured client CA does
// not issue node certificates: only the enrollment CA does.
func startReceiptTestServer(t *testing.T, ca *x509.Certificate, caKey ed25519.PrivateKey, principals []work.RoutedReceiptPrincipal,
	lookup work.EnrolledCertificateLookup,
) string {
	t.Helper()
	server := enrolledTestServerCertificate(t, ca, caKey, []string{"localhost"})
	configured, _, _ := enrolledTestCA(t)
	clientRoots := x509.NewCertPool()
	clientRoots.AddCert(configured)
	service, err := work.New(clientmtls.Authenticator{}, receiptQueryStub{})
	if err != nil {
		t.Fatal(err)
	}
	receipts, err := work.NewRoutedReceiptService(clientmtls.Authenticator{}, receiptWriterStub{}, principals)
	if err != nil {
		t.Fatal(err)
	}
	receipts.WithEnrolledNodes(lookup)
	var base credentials.TransportCredentials
	grpcServer, err := work.NewGRPCServerWithReceipts(service, receipts, nodeServerCredentials(base, server, clientRoots, ca))
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = grpcServer.Serve(listener) }()
	t.Cleanup(grpcServer.Stop)
	return listener.Addr().String()
}

func sendTestReceipt(t *testing.T, connection *nodeControlSwitch, scope domain.NodeRecoveryScope) error {
	t.Helper()
	var receipt domain.SignedOPNsenseInstallation
	receipt.Installation.Permit.NodeRecoveryScope = scope
	raw, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	_, err = v1.NewRoutedReceiptServiceClient(connection).RecordOPNsenseReceipt(ctx, &v1.RecordOPNsenseReceiptRequest{SignedReceipt: raw})
	return err
}

func shortCredentialChecks(t *testing.T) {
	t.Helper()
	previous := nodeCredentialCheckInterval
	nodeCredentialCheckInterval = 10 * time.Millisecond
	t.Cleanup(func() { nodeCredentialCheckInterval = previous })
}

// sendUntilPresented repeats the report on the same connection until the
// controller has seen the given certificate and accepted the report.
func sendUntilPresented(t *testing.T, connection *nodeControlSwitch, scope domain.NodeRecoveryScope, registry *enrollmentRegistryStub, digest string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		err := sendTestReceipt(t, connection, scope)
		if err == nil && registry.saw(digest) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("replaced certificate was not used and accepted: %v", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestNodeReceiptFollowsEnrollmentRotation(t *testing.T) {
	shortCredentialChecks(t)
	ca, caKey, caPEM := enrolledTestCA(t)
	scope := domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "node-a", NamespaceID: "root"}
	first, second := enrolledTestClientCertificate(t, ca, caKey), enrolledTestClientCertificate(t, ca, caKey)
	firstDigest, _ := testCertificateDigest(t, first)
	secondDigest, secondDER := testCertificateDigest(t, second)
	registry := &enrollmentRegistryStub{records: map[string]domain.NodeEnrollment{}, seen: map[string]bool{}}
	address := startReceiptTestServer(t, ca, caKey, []work.RoutedReceiptPrincipal{{CertificateSHA256: firstDigest, Scope: scope}}, registry.lookup)

	directory := filepath.Join(t.TempDir(), "node")
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	writeTestEnrollment(t, directory, first)
	// The agent holds its lock while the other tools read the credential.
	unlock, err := lockEnrollmentDirectory(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	config := nodeReceiptEndpoint{Address: address, CAPEM: string(caPEM), ServerName: "localhost", EnrollmentDirectory: directory}
	connection, err := openNodeReceiptConnection(config)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	if err := sendTestReceipt(t, connection, scope); err != nil {
		t.Fatalf("pinned certificate rejected: %v", err)
	}

	current := domain.NodeEnrollment{Scope: scope, CurrentCertificate: &domain.EnrolledNodeCertificate{DER: secondDER, ExpiresAt: time.Now().Add(time.Hour)}}
	registry.set(secondDigest, current)
	writeTestEnrollment(t, directory, second)
	sendUntilPresented(t, connection, scope, registry, secondDigest)

	other, expired, disabled, cancelled := current, current, current, current
	other.Scope.NodeID = "node-b"
	expired.CurrentCertificate = &domain.EnrolledNodeCertificate{DER: secondDER, ExpiresAt: time.Now().Add(-time.Second)}
	disabled.Disabled, cancelled.Cancelled = true, true
	_, firstDER := testCertificateDigest(t, first)
	superseded := current
	superseded.CurrentCertificate = &domain.EnrolledNodeCertificate{DER: firstDER, ExpiresAt: time.Now().Add(time.Hour)}
	for name, record := range map[string]domain.NodeEnrollment{
		"other scope": other, "expired": expired, "disabled": disabled, "cancelled": cancelled, "superseded": superseded,
	} {
		registry.set(secondDigest, record)
		if err := sendTestReceipt(t, connection, scope); status.Code(err) != codes.PermissionDenied {
			t.Errorf("%s enrollment was not rejected: %v", name, err)
		}
	}
	registry.set(secondDigest, current)
	stranger := scope
	stranger.NodeID = "node-b"
	if err := sendTestReceipt(t, connection, stranger); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("rotated certificate reported for another scope: %v", err)
	}

	config.CertFile = "/unused"
	if _, err := openNodeReceiptConnection(config); err == nil {
		t.Fatal("enrollmentDirectory combined with a static certificate")
	}
}

func TestNodeReceiptReloadsReplacedStaticCertificate(t *testing.T) {
	shortCredentialChecks(t)
	ca, caKey, caPEM := enrolledTestCA(t)
	scope := domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "node-a", NamespaceID: "root"}
	first, second := enrolledTestClientCertificate(t, ca, caKey), enrolledTestClientCertificate(t, ca, caKey)
	firstDigest, _ := testCertificateDigest(t, first)
	secondDigest, _ := testCertificateDigest(t, second)
	// A static node that never enrolled: only the pinned fingerprints pass.
	registry := &enrollmentRegistryStub{records: map[string]domain.NodeEnrollment{}, seen: map[string]bool{}}
	address := startReceiptTestServer(t, ca, caKey, []work.RoutedReceiptPrincipal{{CertificateSHA256: firstDigest, Scope: scope}}, registry.lookup)
	dir := t.TempDir()
	config := nodeReceiptEndpoint{Address: address, CAPEM: string(caPEM), ServerName: "localhost",
		CertFile: filepath.Join(dir, "node.pem"), KeyFile: filepath.Join(dir, "node-key.pem")}
	writeTestKeyPair(t, config.CertFile, config.KeyFile, first)
	connection, err := openNodeReceiptConnection(config)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	if err := sendTestReceipt(t, connection, scope); err != nil || registry.saw(firstDigest) {
		t.Fatalf("pinned static node behaviour changed: %v", err)
	}
	writeTestKeyPair(t, config.CertFile, config.KeyFile, second)
	deadline := time.Now().Add(5 * time.Second)
	for !registry.saw(secondDigest) {
		err := sendTestReceipt(t, connection, scope)
		if time.Now().After(deadline) {
			t.Fatalf("replaced static certificate was not presented: %v", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := sendTestReceipt(t, connection, scope); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("unpinned, unenrolled certificate accepted: %v", err)
	}
}

func TestNodeCredentialExpiryIsWarnedOncePerDay(t *testing.T) {
	ca, caKey, caPEM := enrolledTestCA(t)
	dir := t.TempDir()
	config := nodeReceiptEndpoint{CAPEM: string(caPEM), CertFile: filepath.Join(dir, "node.pem"), KeyFile: filepath.Join(dir, "node-key.pem")}
	writeTestKeyPair(t, config.CertFile, config.KeyFile, enrolledTestClientCertificate(t, ca, caKey))
	var output bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&output)
	defer log.SetOutput(previous)
	_, source, err := nodeReceiptTLS(config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := source.current(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(output.String(), "node client certificate expires at"); got != 1 {
		t.Fatalf("expiry warnings = %d", got)
	}
}
