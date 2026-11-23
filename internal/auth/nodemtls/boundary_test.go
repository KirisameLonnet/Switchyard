package nodemtls

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/structpb"
)

type testRegistry struct {
	mu          sync.RWMutex
	rows        map[[32]byte][]nodeBinding
	unavailable bool
}

func (r *testRegistry) lookup(_ context.Context, id [32]byte) ([]nodeBinding, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.unavailable {
		return nil, errors.New("unavailable")
	}
	return append([]nodeBinding(nil), r.rows[id]...), nil
}
func (r *testRegistry) set(id [32]byte, rows ...nodeBinding) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rows[id] = rows
}

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func makeCA(t *testing.T, n int64, expiry ...time.Time) testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(n), Subject: pkix.Name{CommonName: "test ca"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	if len(expiry) != 0 {
		template.NotAfter = expiry[0]
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return testCA{cert, key}
}
func makeLeaf(t *testing.T, ca testCA, n int64, eku x509.ExtKeyUsage, start, end time.Time) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(n), Subject: pkix.Name{CommonName: "identical-untrusted-cn"}, DNSNames: []string{"test.local"}, NotBefore: start, NotAfter: end, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{eku}}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// A test-only protobuf endpoint; success merely means the declared scope
// matched the certificate registry. No receipt is accepted or persisted.
type testService interface {
	check(context.Context, *structpb.Struct) (*emptypb.Empty, error)
}
type scopeService struct {
	reg    registry
	passes atomic.Int64
}

func (s *scopeService) check(ctx context.Context, in *structpb.Struct) (*emptypb.Empty, error) {
	if in == nil || len(in.ProtoReflect().GetUnknown()) != 0 || len(in.Fields) != 2 {
		return nil, status.Error(codes.InvalidArgument, "invalid scope")
	}
	tenant, tok := in.Fields["tenant"]
	node, nok := in.Fields["node"]
	if !tok || !nok || tenant == nil || node == nil {
		return nil, status.Error(codes.InvalidArgument, "invalid scope")
	}
	if len(tenant.ProtoReflect().GetUnknown()) != 0 || len(node.ProtoReflect().GetUnknown()) != 0 {
		return nil, status.Error(codes.InvalidArgument, "invalid scope")
	}
	if _, ok := tenant.Kind.(*structpb.Value_StringValue); !ok {
		return nil, status.Error(codes.InvalidArgument, "invalid scope")
	}
	if _, ok := node.Kind.(*structpb.Value_StringValue); !ok {
		return nil, status.Error(codes.InvalidArgument, "invalid scope")
	}
	if matchScope(ctx, s.reg, tenant.GetStringValue(), node.GetStringValue()) != nil {
		return nil, status.Error(codes.PermissionDenied, "denied")
	}
	s.passes.Add(1)
	return &emptypb.Empty{}, nil
}

var testDesc = grpc.ServiceDesc{ServiceName: "switchyard.test.Scope", HandlerType: (*testService)(nil), Methods: []grpc.MethodDesc{{MethodName: "Check", Handler: func(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
	in := new(structpb.Struct)
	if err := dec(in); err != nil {
		return nil, err
	}
	if interceptor == nil {
		return srv.(testService).check(ctx, in)
	}
	return interceptor(ctx, in, &grpc.UnaryServerInfo{Server: srv, FullMethod: "/switchyard.test.Scope/Check"}, func(ctx context.Context, req any) (any, error) {
		return srv.(testService).check(ctx, req.(*structpb.Struct))
	})
}}}}

func TestRealMTLSScopeBoundary(t *testing.T) {
	now := time.Now()
	ca := makeCA(t, 1)
	other := makeCA(t, 2)
	serverCert := makeLeaf(t, ca, 3, x509.ExtKeyUsageServerAuth, now.Add(-time.Minute), now.Add(time.Hour))
	a := makeLeaf(t, ca, 4, x509.ExtKeyUsageClientAuth, now.Add(-time.Minute), now.Add(time.Hour))
	b := makeLeaf(t, ca, 5, x509.ExtKeyUsageClientAuth, now.Add(-time.Minute), now.Add(time.Hour))
	c := makeLeaf(t, ca, 6, x509.ExtKeyUsageClientAuth, now.Add(-time.Minute), now.Add(time.Hour))
	unknown := makeLeaf(t, ca, 7, x509.ExtKeyUsageClientAuth, now.Add(-time.Minute), now.Add(time.Hour))
	wrongCA := makeLeaf(t, other, 8, x509.ExtKeyUsageClientAuth, now.Add(-time.Minute), now.Add(time.Hour))
	expired := makeLeaf(t, ca, 9, x509.ExtKeyUsageClientAuth, now.Add(-time.Hour), now.Add(-time.Minute))
	future := makeLeaf(t, ca, 10, x509.ExtKeyUsageClientAuth, now.Add(time.Minute), now.Add(time.Hour))
	wrongEKU := makeLeaf(t, ca, 11, x509.ExtKeyUsageServerAuth, now.Add(-time.Minute), now.Add(time.Hour))
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	reg := &testRegistry{rows: make(map[[32]byte][]nodeBinding)}
	reg.set(sha256.Sum256(a.Certificate[0]), nodeBinding{"tenant-a", "node-a"})
	reg.set(sha256.Sum256(b.Certificate[0]), nodeBinding{"tenant-a", "node-b"})
	reg.set(sha256.Sum256(c.Certificate[0]), nodeBinding{"tenant-b", "node-c"})
	listener := bufconn.Listen(1 << 20)
	defer listener.Close()
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool})), grpc.MaxRecvMsgSize(8<<10))
	service := &scopeService{reg: reg}
	server.RegisterService(&testDesc, service)
	go func() { _ = server.Serve(listener) }()
	defer server.Stop()
	dial := func(cert *tls.Certificate) *grpc.ClientConn {
		t.Helper()
		cfg := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, ServerName: "test.local"}
		if cert != nil {
			cfg.Certificates = []tls.Certificate{*cert}
		}
		conn, err := grpc.NewClient("passthrough:///in-memory", grpc.WithTransportCredentials(credentials.NewTLS(cfg)), grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	call := func(conn *grpc.ClientConn, tenant, node string, spoof bool) error {
		t.Helper()
		in, _ := structpb.NewStruct(map[string]any{"tenant": tenant, "node": node})
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		if spoof {
			ctx = metadata.AppendToOutgoingContext(ctx, "tenant", "tenant-a", "node", "node-a")
		}
		return conn.Invoke(ctx, "/switchyard.test.Scope/Check", in, &emptypb.Empty{})
	}
	caConn, cbConn, ccConn := dial(&a), dial(&b), dial(&c)
	for _, tc := range []struct {
		name         string
		conn         *grpc.ClientConn
		tenant, node string
		ok, spoof    bool
	}{
		{"a", caConn, "tenant-a", "node-a", true, false}, {"b", cbConn, "tenant-a", "node-b", true, false}, {"c", ccConn, "tenant-b", "node-c", true, false},
		{"same tenant other node", caConn, "tenant-a", "node-b", false, false}, {"cross tenant", caConn, "tenant-b", "node-c", false, false}, {"spoof metadata", cbConn, "tenant-a", "node-a", false, true}, {"unregistered same cn", dial(&unknown), "tenant-a", "node-a", false, false}, {"empty node", caConn, "tenant-a", "", false, false},
		{"no client cert", dial(nil), "tenant-a", "node-a", false, false}, {"wrong ca", dial(&wrongCA), "tenant-a", "node-a", false, false}, {"expired", dial(&expired), "tenant-a", "node-a", false, false}, {"not yet valid", dial(&future), "tenant-a", "node-a", false, false}, {"wrong eku", dial(&wrongEKU), "tenant-a", "node-a", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := service.passes.Load()
			err := call(tc.conn, tc.tenant, tc.node, tc.spoof)
			if (err == nil) != tc.ok {
				t.Fatalf("unexpected result: %v", err)
			}
			if !tc.ok && service.passes.Load() != before {
				t.Fatal("denied request reached success")
			}
		})
	}
	for _, tc := range []struct {
		name        string
		makeRequest func() *structpb.Struct
	}{
		{"unknown top-level field", func() *structpb.Struct {
			in, _ := structpb.NewStruct(map[string]any{"tenant": "tenant-a", "node": "node-a"})
			in.ProtoReflect().SetUnknown([]byte{0xa0, 0x06, 0x01})
			return in
		}},
		{"unknown nested field", func() *structpb.Struct {
			in, _ := structpb.NewStruct(map[string]any{"tenant": "tenant-a", "node": "node-a"})
			in.Fields["node"].ProtoReflect().SetUnknown([]byte{0xa0, 0x06, 0x01})
			return in
		}},
		{"extra field", func() *structpb.Struct {
			in, _ := structpb.NewStruct(map[string]any{"tenant": "tenant-a", "node": "node-a", "extra": true})
			return in
		}},
		{"wrong type", func() *structpb.Struct {
			in, _ := structpb.NewStruct(map[string]any{"tenant": "tenant-a", "node": true})
			return in
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := service.passes.Load()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			err := caConn.Invoke(ctx, "/switchyard.test.Scope/Check", tc.makeRequest(), &emptypb.Empty{})
			if status.Code(err) != codes.InvalidArgument || service.passes.Load() != before {
				t.Fatalf("malformed request accepted: %v", err)
			}
		})
	}
	id := sha256.Sum256(a.Certificate[0])
	reg.set(id, nodeBinding{"tenant-a", "node-a"}, nodeBinding{"tenant-a", "node-a"})
	if call(caConn, "tenant-a", "node-a", false) == nil {
		t.Fatal("ambiguous registry accepted")
	}
	reg.set(id)
	if call(caConn, "tenant-a", "node-a", false) == nil {
		t.Fatal("revoked certificate accepted on existing connection")
	}
	reg.set(id, nodeBinding{"tenant-a", "node-a"})
	reg.mu.Lock()
	reg.unavailable = true
	reg.mu.Unlock()
	if call(caConn, "tenant-a", "node-a", false) == nil {
		t.Fatal("unknown registry accepted")
	}
}

func TestRejectMissingTransportAndInvalidRegistry(t *testing.T) {
	reg := &testRegistry{rows: make(map[[32]byte][]nodeBinding)}
	var nilReg *testRegistry
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		name string
		ctx  context.Context
		reg  registry
	}{
		{"nil context", nil, reg}, {"canceled", ctx, reg}, {"nil registry", context.Background(), nil},
		{"typed nil registry", context.Background(), nilReg}, {"no peer", context.Background(), reg},
		{"non TLS peer", peer.NewContext(context.Background(), &peer.Peer{}), reg},
		{"unverified TLS peer", peer.NewContext(context.Background(), &peer.Peer{AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{HandshakeComplete: true}}}), reg},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !errors.Is(matchScope(tc.ctx, tc.reg, "tenant", "node"), errIdentity) {
				t.Fatal("untrusted context accepted")
			}
		})
	}
}

type delayedRegistry struct {
	base    *testRegistry
	entered chan struct{}
	release chan struct{}
}

func (r *delayedRegistry) lookup(ctx context.Context, id [32]byte) ([]nodeBinding, error) {
	close(r.entered)
	select {
	case <-r.release:
		return r.base.lookup(ctx, id)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestLookupCrossesCertificateExpiry(t *testing.T) {
	for _, mode := range []string{"leaf", "ca"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Now()
			expiry := now.Truncate(time.Second).Add(4 * time.Second)
			ca := makeCA(t, 100)
			if mode == "ca" {
				ca = makeCA(t, 101, expiry)
			}
			leafExpiry := now.Add(time.Hour)
			if mode == "leaf" {
				leafExpiry = expiry
			}
			serverCert := makeLeaf(t, ca, 102, x509.ExtKeyUsageServerAuth, now.Add(-time.Minute), now.Add(time.Hour))
			clientCert := makeLeaf(t, ca, 103, x509.ExtKeyUsageClientAuth, now.Add(-time.Minute), leafExpiry)
			pool := x509.NewCertPool()
			pool.AddCert(ca.cert)
			base := &testRegistry{rows: make(map[[32]byte][]nodeBinding)}
			base.set(sha256.Sum256(clientCert.Certificate[0]), nodeBinding{"tenant", "node"})
			reg := &delayedRegistry{base: base, entered: make(chan struct{}), release: make(chan struct{})}
			listener := bufconn.Listen(1 << 20)
			defer listener.Close()
			server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool})))
			service := &scopeService{reg: reg}
			server.RegisterService(&testDesc, service)
			go func() { _ = server.Serve(listener) }()
			defer server.Stop()
			conn, err := grpc.NewClient("passthrough:///in-memory", grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, ServerName: "test.local", Certificates: []tls.Certificate{clientCert}})), grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			in, _ := structpb.NewStruct(map[string]any{"tenant": "tenant", "node": "node"})
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- conn.Invoke(ctx, "/switchyard.test.Scope/Check", in, &emptypb.Empty{}) }()
			select {
			case <-reg.entered:
			case err := <-done:
				t.Fatalf("failed before lookup: %v", err)
			case <-ctx.Done():
				t.Fatal("lookup was not reached")
			}
			delay := time.Until(expiry) + 20*time.Millisecond
			if delay > 0 {
				timer := time.NewTimer(delay)
				select {
				case <-timer.C:
				case <-ctx.Done():
					timer.Stop()
					t.Fatal("deadline before expiry")
				}
			}
			close(reg.release)
			if err := <-done; status.Code(err) != codes.PermissionDenied {
				t.Fatalf("expired %s accepted or unexpected error: %v", mode, err)
			}
			if service.passes.Load() != 0 {
				t.Fatal("expired certificate reached success")
			}
		})
	}
}
