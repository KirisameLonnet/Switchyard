package openwrt

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestObserveManagementPathAcceptsLoopbackAsLocal(t *testing.T) {
	caPEM, server := localManagementTestCertificate(t, "controller.test")
	listener := localManagementTestListener(t, server)
	defer listener.Close()
	port := uint16(listener.Addr().(*net.TCPAddr).Port)
	path := ManagementPath{
		Network: ManagementLoopbackNetwork, Source: netip.MustParseAddr("127.0.0.1"),
		Endpoint: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port), TLSName: "controller.test",
		CAPEM: string(caPEM), PeerKeyDigest: localManagementTestDigest(server.Leaf.RawSubjectPublicKeyInfo),
	}
	digest, err := ObserveManagementPath(context.Background(), path, "br-lan")
	if err != nil || digest == "" {
		t.Fatalf("loopback management path: %q %v", digest, err)
	}

	mismatched := path
	mismatched.TLSName = "other.test"
	if _, err := ObserveManagementPath(context.Background(), mismatched, "br-lan"); err == nil {
		t.Fatal("accepted a certificate whose name does not match the management TLS name")
	}

	mixed := path
	mixed.Endpoint = netip.AddrPortFrom(netip.MustParseAddr("::1"), port)
	if _, err := ObserveManagementPath(context.Background(), mixed, "br-lan"); err == nil {
		t.Fatal("accepted a loopback management path with mismatched families")
	}

	nonLocal := path
	nonLocal.Source = netip.MustParseAddr("10.0.0.2")
	if _, err := ObserveManagementPath(context.Background(), nonLocal, "br-lan"); err == nil {
		t.Fatal("accepted a loopback endpoint from a non-loopback source")
	}
}

func localManagementTestDigest(spki []byte) string {
	digest := sha256.Sum256(spki)
	return hex.EncodeToString(digest[:])
}

func localManagementTestCertificate(t *testing.T, name string) ([]byte, tls.Certificate) {
	t.Helper()
	caPublic, caPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "switchyard test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, caPublic, caPrivate)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca, public, caPrivate)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		tls.Certificate{Certificate: [][]byte{der}, PrivateKey: private, Leaf: leaf}
}

func localManagementTestListener(t *testing.T, server tls.Certificate) net.Listener {
	t.Helper()
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{server},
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
