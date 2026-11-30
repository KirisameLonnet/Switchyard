//go:build switchyard_isolated_test && linux

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

// This fixture terminates node mTLS and forwards with the same isolated node
// identity to the real Work process. It closes the node's TLS connection only
// after the real successful reply and exact durable transaction are observed.
// The proxy never returns the successful protobuf response to the node.
type pfReceiptACKLossProxy struct {
	v1.UnimplementedRoutedReceiptServiceServer
	client   v1.RoutedReceiptServiceClient
	intent   *clientv3.Client
	prefix   string
	exact    []byte
	leaf     []byte
	requests atomic.Int32
	accepted chan pfReceiptACKLossResult
}

type pfReceiptACKLossResult struct {
	revision int64
	err      error
}

type pfACKLossPeer struct {
	credentials.TLSInfo
	connection net.Conn
}

type pfACKLossCredentials struct {
	credentials.TransportCredentials
}

func (c pfACKLossCredentials) Clone() credentials.TransportCredentials {
	return pfACKLossCredentials{c.TransportCredentials.Clone()}
}

func (c pfACKLossCredentials) ServerHandshake(connection net.Conn) (net.Conn, credentials.AuthInfo, error) {
	secured, auth, err := c.TransportCredentials.ServerHandshake(connection)
	if err != nil {
		return nil, nil, err
	}
	info, ok := auth.(credentials.TLSInfo)
	if !ok {
		secured.Close()
		return nil, nil, fmt.Errorf("fault fixture expected verified TLS")
	}
	return secured, pfACKLossPeer{TLSInfo: info, connection: secured}, nil
}

func (p *pfReceiptACKLossProxy) RecordOPNsenseReceipt(ctx context.Context, request *v1.RecordOPNsenseReceiptRequest) (*v1.RecordOPNsenseReceiptResponse, error) {
	identity, ok := peer.FromContext(ctx)
	if !ok {
		return nil, status.Error(codes.PermissionDenied, "missing native node")
	}
	transport, ok := identity.AuthInfo.(pfACKLossPeer)
	if !ok || len(transport.State.VerifiedChains) == 0 || len(transport.State.PeerCertificates) != 1 ||
		!bytes.Equal(transport.State.PeerCertificates[0].Raw, p.leaf) || !bytes.Equal(request.SignedReceipt, p.exact) {
		return nil, status.Error(codes.PermissionDenied, "unrelated native node or receipt")
	}
	if p.requests.Add(1) != 1 {
		return nil, status.Error(codes.FailedPrecondition, "single ACK loss already injected")
	}
	// Headers acknowledge no installation result. Sending them prevents gRPC
	// transparent transport retry from hiding the injected lost response.
	if err := grpc.SendHeader(ctx, metadata.Pairs("x-switchyard-isolated-fault", "receipt-ack-loss")); err != nil {
		p.accepted <- pfReceiptACKLossResult{err: err}
		return nil, err
	}
	if _, err := p.client.RecordOPNsenseReceipt(ctx, request); err != nil {
		p.accepted <- pfReceiptACKLossResult{err: err}
		return nil, err
	}
	var proof domain.SignedOPNsenseInstallation
	if err := json.Unmarshal(p.exact, &proof); err != nil {
		p.accepted <- pfReceiptACKLossResult{err: err}
		return nil, status.Error(codes.Internal, "invalid accepted receipt")
	}
	id := base64.RawURLEncoding.EncodeToString([]byte(proof.Installation.Permit.OperationID))
	rows, err := p.intent.Txn(ctx).Then(clientv3.OpGet(p.prefix+"/opnsense-receipts/"+id),
		clientv3.OpGet(p.prefix+"/opnsense-confirmed")).Commit()
	if err != nil || len(rows.Responses) != 2 {
		p.accepted <- pfReceiptACKLossResult{err: fmt.Errorf("durable acceptance read: %v", err)}
		return nil, status.Error(codes.Internal, "durable acceptance unavailable")
	}
	history, current := rows.Responses[0].GetResponseRange().Kvs, rows.Responses[1].GetResponseRange().Kvs
	if len(history) != 1 || len(current) != 1 || history[0].Lease != 0 || current[0].Lease != 0 ||
		history[0].Version != 1 || current[0].Version != 1 || history[0].CreateRevision != history[0].ModRevision ||
		history[0].ModRevision != current[0].ModRevision || !bytes.Equal(history[0].Value, p.exact) || !bytes.Equal(current[0].Value, p.exact) {
		p.accepted <- pfReceiptACKLossResult{err: fmt.Errorf("real Work did not atomically accept the exact immutable receipt")}
		return nil, status.Error(codes.Internal, "durable acceptance mismatch")
	}
	transport.connection.SetWriteDeadline(time.Now().Add(time.Second))
	err = transport.connection.Close()
	p.accepted <- pfReceiptACKLossResult{revision: history[0].ModRevision, err: err}
	return nil, status.Error(codes.Unavailable, "accepted receipt ACK deliberately lost")
}

func startPFReceiptACKLossProxy(t *testing.T, prefix string, intent *clientv3.Client,
	proof domain.SignedOPNsenseInstallation,
) *pfReceiptACKLossProxy {
	t.Helper()
	var endpoint nodeReceiptEndpoint
	if err := readAuthorizeInput(filepath.Join(pfGuestClientDirectory, "work-assigned.json"), &endpoint, 128<<10); err != nil {
		t.Fatal(err)
	}
	endpoint.Address = pfReceiptFirst
	connection, err := openNodeReceiptConnection(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { connection.Close() })
	certificate, err := tls.LoadX509KeyPair(endpoint.CertFile, endpoint.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	clientCA, err := os.ReadFile(filepath.Join(pfGuestClientDirectory, "work-client-ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	clients := x509.NewCertPool()
	if !clients.AppendCertsFromPEM(clientCA) {
		t.Fatal("invalid isolated node CA")
	}
	serverCertificate, err := tls.LoadX509KeyPair("/tmp/cert.pem", "/tmp/key.pem")
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:8559")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	proxy := &pfReceiptACKLossProxy{client: v1.NewRoutedReceiptServiceClient(connection), intent: intent, prefix: prefix,
		exact: []byte(testJSON(t, proof)), leaf: certificate.Certificate[0], accepted: make(chan pfReceiptACKLossResult, 1)}
	transport := credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCertificate},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clients})
	server := grpc.NewServer(grpc.Creds(pfACKLossCredentials{transport}), grpc.MaxRecvMsgSize(20<<10))
	v1.RegisterRoutedReceiptServiceServer(server, proxy)
	t.Cleanup(server.Stop)
	go server.Serve(listener)
	return proxy
}

func verifyPFReceiptACKLost(t *testing.T, ctx context.Context, proxy *pfReceiptACKLossProxy,
	proof domain.SignedOPNsenseInstallation,
) int64 {
	t.Helper()
	var accepted pfReceiptACKLossResult
	timer := time.NewTimer(40 * time.Second)
	defer timer.Stop()
	select {
	case accepted = <-proxy.accepted:
	case <-timer.C:
		t.Fatal("native OPNsense did not reach the real Work ACK-loss injection")
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if accepted.err != nil || accepted.revision <= 0 {
		t.Fatalf("the ACK-loss fixture did not observe real durable acceptance then close TLS: %v", accepted.err)
	}
	waitServeTestWithin(t, ctx, nil, 18*time.Second, "native OPNsense observed actual lost Work ACK", func() bool {
		_, err := os.Stat("/tmp/pf-ack-lost.json")
		return err == nil
	})
	var lost struct {
		ReceiptDigest string `json:"receiptSha256"`
		ErrorCode     string `json:"errorCode"`
		NativeStable  bool   `json:"nativeStateUnchanged"`
	}
	if err := readAuthorizeInput("/tmp/pf-ack-lost.json", &lost, 8<<10); err != nil || !lost.NativeStable ||
		lost.ErrorCode != "Unavailable" || lost.ReceiptDigest != serveTestDigest([]byte(testJSON(t, proof))) {
		t.Fatalf("native node did not observe the lost ACK with the same durable proof: %v", err)
	}
	t.Logf("real Work accepted native OPNsense receipt at revision %d; proxy closed the node TLS connection before its response, native CLI returned Unavailable and retained PF, config and signed journal", accepted.revision)
	return accepted.revision
}
