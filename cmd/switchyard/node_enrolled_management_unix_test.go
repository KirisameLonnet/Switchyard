//go:build linux || freebsd

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"

	v1 "switchyard/api/switchyard/v1"
)

func TestResolveEnrolledManagementTarget(t *testing.T) {
	accepted := []struct {
		raw     string
		loop    bool
		private bool
	}{
		{"127.0.0.1:8444", true, false},
		{"[::1]:8444", true, false},
		{"10.0.2.15:8444", false, true},
		{"192.168.1.10:8444", false, true},
		{"[fd00::10]:8444", false, true},
		{"localhost:8444", true, false},
	}
	for _, row := range accepted {
		target, err := resolveEnrolledManagementTarget(context.Background(), row.raw)
		if err != nil {
			t.Fatalf("rejected %q: %v", row.raw, err)
		}
		if target.port != 8444 || len(target.addrs) == 0 {
			t.Fatalf("%q parsed as %+v", row.raw, target)
		}
		if row.loop && !anyEnrolledAddress(target.addrs, netip.Addr.IsLoopback) {
			t.Fatalf("%q did not resolve to loopback: %v", row.raw, target.addrs)
		}
		if row.private && !anyEnrolledAddress(target.addrs, netip.Addr.IsPrivate) {
			t.Fatalf("%q did not resolve to a private address: %v", row.raw, target.addrs)
		}
	}

	rejected := []string{
		"127.0.0.1", "127.0.0.1:0", "127.0.0.1:70000", "127.0.0.1:http",
		"0.0.0.0:8444", "[::]:8444", "224.0.0.1:8444", "::1:8444",
		"[::ffff:127.0.0.1]:8444", "bad host:8444", "-bad.example:8444",
		"bad-.example:8444", "a..b:8444", ":8444", "",
		"169.254.1.1:8444", "[fe80::1]:8444", "[fe80::1%eth0]:8444",
	}
	for _, raw := range rejected {
		if _, err := resolveEnrolledManagementTarget(context.Background(), raw); err == nil {
			t.Fatalf("accepted invalid endpoint %q", raw)
		}
	}
}

func TestDiscoverEnrolledManagementConnectionLocalAndHostname(t *testing.T) {
	caCert, caKey, caPEM := enrolledTestCA(t)
	server := enrolledTestServerCertificate(t, caCert, caKey, []string{"controller.test"})
	client := enrolledTestClientCertificate(t, caCert, caKey)
	listener := enrolledTestTLSListener(t, server, caPEM)
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	state := localEnrollmentState{Controller: "https://controller.test", CAPEM: string(caPEM), TLSPrivateKey: client.key}
	credential := &v1.NodeCredential{CertificatePem: string(client.pem)}

	endpoints := []string{net.JoinHostPort("127.0.0.1", strconv.Itoa(port))}
	if addresses, err := net.LookupHost("localhost"); err == nil && anyEnrolledHost(addresses, "127.0.0.1") {
		endpoints = append(endpoints, net.JoinHostPort("localhost", strconv.Itoa(port)))
	}
	for _, endpoint := range endpoints {
		credential.InventoryEndpoint = endpoint
		connection, err := discoverEnrolledManagementConnection(context.Background(), state, credential)
		if err != nil {
			t.Fatalf("endpoint %q: %v", endpoint, err)
		}
		if !connection.endpoint.Addr().IsLoopback() || !connection.source.IsLoopback() || connection.name != "controller.test" {
			t.Fatalf("endpoint %q connected via %+v", endpoint, connection)
		}
		if connection.peerDigest == "" || connection.certificate == nil {
			t.Fatalf("endpoint %q did not pin the TLS peer", endpoint)
		}
	}

	mismatched := enrolledTestServerCertificate(t, caCert, caKey, []string{"other.test"})
	mismatchedListener := enrolledTestTLSListener(t, mismatched, caPEM)
	defer mismatchedListener.Close()
	credential.InventoryEndpoint = net.JoinHostPort("127.0.0.1", strconv.Itoa(mismatchedListener.Addr().(*net.TCPAddr).Port))
	if _, err := discoverEnrolledManagementConnection(context.Background(), state, credential); err == nil {
		t.Fatal("accepted a certificate whose name does not match the controller")
	}
}

func TestDiscoverEnrolledManagementConnectionPrivateAddress(t *testing.T) {
	address := firstPrivateIPv4(t)
	caCert, caKey, caPEM := enrolledTestCA(t)
	server := enrolledTestServerCertificate(t, caCert, caKey, []string{"controller.test"})
	client := enrolledTestClientCertificate(t, caCert, caKey)
	listener := enrolledTestTLSListenerAt(t, net.JoinHostPort(address, "0"), server, caPEM)
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	state := localEnrollmentState{Controller: "https://controller.test", CAPEM: string(caPEM), TLSPrivateKey: client.key}
	credential := &v1.NodeCredential{CertificatePem: string(client.pem), InventoryEndpoint: net.JoinHostPort(address, strconv.Itoa(port))}
	connection, err := discoverEnrolledManagementConnection(context.Background(), state, credential)
	if err != nil {
		t.Fatalf("private endpoint %s: %v", credential.InventoryEndpoint, err)
	}
	if connection.endpoint.Addr().String() != address || connection.endpoint.Addr().IsLoopback() {
		t.Fatalf("private endpoint connected via %+v", connection)
	}
}

func firstPrivateIPv4(t *testing.T) string {
	t.Helper()
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range addresses {
		prefix, err := netip.ParsePrefix(raw.String())
		if err == nil && prefix.Addr().Is4() && prefix.Addr().IsPrivate() && !prefix.Addr().IsLoopback() {
			return prefix.Addr().String()
		}
	}
	t.Skip("no private IPv4 address on this host")
	return ""
}

func anyEnrolledAddress(addresses []netip.Addr, match func(netip.Addr) bool) bool {
	for _, address := range addresses {
		if match(address) {
			return true
		}
	}
	return false
}

func anyEnrolledHost(addresses []string, want string) bool {
	for _, address := range addresses {
		if address == want {
			return true
		}
	}
	return false
}

type enrolledTestCertificate struct {
	pem []byte
	key []byte
}

func enrolledTestCA(t *testing.T) (*x509.Certificate, ed25519.PrivateKey, []byte) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "switchyard test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return certificate, private, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func enrolledTestServerCertificate(t *testing.T, ca *x509.Certificate, caKey ed25519.PrivateKey, names []string) tls.Certificate {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca, public, caKey)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: private, Leaf: certificate}
}

func enrolledTestClientCertificate(t *testing.T, ca *x509.Certificate, caKey ed25519.PrivateKey) enrolledTestCertificate {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "switchyard node"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca, public, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return enrolledTestCertificate{pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), key: []byte(private)}
}

func enrolledTestTLSListener(t *testing.T, server tls.Certificate, caPEM []byte) net.Listener {
	t.Helper()
	return enrolledTestTLSListenerAt(t, "127.0.0.1:0", server, caPEM)
}

func enrolledTestTLSListenerAt(t *testing.T, address string, server tls.Certificate, caPEM []byte) net.Listener {
	t.Helper()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		t.Fatal("invalid test CA")
	}
	listener, err := tls.Listen("tcp", address, &tls.Config{
		MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{server}, NextProtos: []string{"h2"},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots,
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer connection.Close()
				_ = connection.(*tls.Conn).HandshakeContext(context.Background())
			}()
		}
	}()
	return listener
}

func TestEnrolledManagementEndpointBound(t *testing.T) {
	rows := []struct {
		raw      string
		endpoint string
		want     bool
	}{
		{"127.0.0.1:8444", "127.0.0.1:8444", true},
		{"127.0.0.1:8444", "127.0.0.2:8444", false},
		{"10.0.2.15:8444", "10.0.2.15:9444", false},
		{"localhost:8444", "127.0.0.1:8444", true},
		{"localhost:8444", "10.0.2.15:8444", false},
		{"localhost:8444", "127.0.0.1:9444", false},
		{"switchyard-unresolvable.invalid:8444", "10.0.2.15:8444", true},
		{"switchyard-unresolvable.invalid:8444", "224.0.0.1:8444", false},
		{"switchyard-unresolvable.invalid:8444", "10.0.2.15:9444", false},
		{"bad host:8444", "10.0.2.15:8444", false},
	}
	for _, row := range rows {
		if got := enrolledManagementEndpointBound(row.raw, netip.MustParseAddrPort(row.endpoint)); got != row.want {
			t.Fatalf("bound(%q, %q) = %v, want %v", row.raw, row.endpoint, got, row.want)
		}
	}
}
