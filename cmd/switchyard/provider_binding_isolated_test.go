//go:build switchyard_isolated_test && linux

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"switchyard/internal/adapters/etcd"
	"switchyard/internal/auth/oryauth"
)

func serveTestProviderDigest(t *testing.T) string {
	t.Helper()
	pair, err := tls.LoadX509KeyPair("/tmp/cert.pem", "/tmp/key.pem")
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return serveTestDigest(cert.RawSubjectPublicKeyInfo)
}

func serveTestProviderBinding(t *testing.T, ctx context.Context, dir string, config serveConfig, relay *serveTestRelay, client *http.Client, readPath string) {
	t.Helper()
	trust, err := tls.LoadX509KeyPair("/tmp/cert.pem", "/tmp/key.pem")
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(trust.Certificate[0])
	if err != nil || !ca.IsCA {
		t.Fatal("the original provider test credential must support the same-CA case")
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "unissued kratos peer"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	cert, err := x509.CreateCertificate(rand.Reader, template, ca, public, trust.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	unissued, err := x509.ParseCertificate(cert)
	if err != nil || serveTestProviderDigest(t) == serveTestDigest(unissued.RawSubjectPublicKeyInfo) {
		t.Fatal("expected an independently generated peer key")
	}
	serverConfig := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{cert}, PrivateKey: private}}}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", serverConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var calls atomic.Int64
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusOK)
	})}
	go server.Serve(listener)
	defer server.Close()
	candidate := "https://" + listener.Addr().String()
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	check := etcd.InitialIntentPeerVerifier(etcd.WriterHead{IntentServerKeys: []string{serveTestDigest(unissued.RawSubjectPublicKeyInfo)}})
	if err := oryauth.CheckProductionPeer(ctx, candidate, roots, check); err != nil {
		t.Fatal("alternate peer must pass ordinary TLS and its own exact key check")
	}
	wrong := config
	wrong.HTTPListen = "127.0.0.1:0"
	wrong.Ory.Whoami = candidate
	file := filepath.Join(dir, "serve-unissued-provider.json")
	writeServeTestJSON(t, file, wrong)
	reply, err := exec.CommandContext(ctx, "/tmp/switchyard", "serve", "--config", file).CombinedOutput()
	if err == nil || !strings.Contains(string(reply), "issued Kratos TLS identity is unavailable") {
		t.Fatalf("formal serve accepted a different key from the expected CA: %v (%s)", err, reply)
	}
	relay.replaceTarget(listener.Addr().String())
	defer relay.replaceTarget("127.0.0.1:4433")
	login, _ := serveTestRequest(t, ctx, client, http.MethodGet, "/self-service/login/browser", nil, false)
	session, _ := serveTestRequest(t, ctx, client, http.MethodGet, readPath, nil, false)
	if login < 500 || session < 500 || calls.Load() != 0 {
		t.Fatalf("same-CA unissued peer reached through a live replica: login=%d session=%d upstream HTTP=%d", login, session, calls.Load())
	}
	t.Log("issued serve started with real Kratos and rejected an unissued same-CA leaf both at startup and in live browser and session transports")
}
