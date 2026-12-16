//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/agent"
	"switchyard/internal/domain"
)

type fakeControlTarget struct {
	mu        sync.Mutex
	calls     int
	err       error
	reachable bool
	closed    bool
}

func (f *fakeControlTarget) Invoke(context.Context, string, any, any, ...grpc.CallOption) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return f.err
}

func (f *fakeControlTarget) NewStream(context.Context, *grpc.StreamDesc, string, ...grpc.CallOption) (grpc.ClientStream, error) {
	return nil, status.Error(codes.Unimplemented, "unused")
}
func (f *fakeControlTarget) Close() error { f.closed = true; return nil }
func (f *fakeControlTarget) Reachable(context.Context) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reachable
}
func (f *fakeControlTarget) set(err error, reachable bool) {
	f.mu.Lock()
	f.err, f.reachable = err, reachable
	f.mu.Unlock()
}
func (f *fakeControlTarget) count() int { f.mu.Lock(); defer f.mu.Unlock(); return f.calls }

func TestNodeControlSwitchFailsOverAfterTheLimitAndReturnsToTheLocalSite(t *testing.T) {
	local, peer := &fakeControlTarget{}, &fakeControlTarget{reachable: true}
	clock := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	control := newNodeControlSwitch([]string{"10.20.0.1:7443", "10.20.1.1:7443"}, []controlTarget{local, peer}, 30*time.Second, time.Hour)
	control.now = func() time.Time { return clock }
	var events []string
	control.SetOnSwitch(func(from, to, reason string) { events = append(events, from+">"+to) })
	call := func() error { return control.Invoke(t.Context(), "/m", nil, nil) }

	if call() != nil || control.Active() != "10.20.0.1:7443" || local.count() != 1 {
		t.Fatal("the local site was not preferred")
	}
	// A refusal that is not an outage never moves the node.
	local.set(status.Error(codes.PermissionDenied, "no"), false)
	clock = clock.Add(time.Hour)
	call()
	call()
	if control.Active() != "10.20.0.1:7443" {
		t.Fatal("an application error moved the node to the peer")
	}
	// The local site stops answering. Before the limit the node stays and no
	// call reaches the peer; after it the node moves, once.
	local.set(status.Error(codes.Unavailable, "down"), false)
	call()
	clock = clock.Add(29 * time.Second)
	call()
	if control.Active() != "10.20.0.1:7443" || peer.count() != 0 {
		t.Fatal("the node moved before the limit")
	}
	clock = clock.Add(2 * time.Second)
	call()
	if control.Active() != "10.20.1.1:7443" || len(events) != 1 || events[0] != "10.20.0.1:7443>10.20.1.1:7443" {
		t.Fatalf("the node did not switch: active=%s events=%v", control.Active(), events)
	}
	localCalls := local.count()
	if err := call(); err != nil || peer.count() != 1 || local.count() != localCalls {
		t.Fatalf("calls did not move wholly to the peer: peer=%d local=%d err=%v", peer.count(), local.count()-localCalls, err)
	}
	// The local site stays down: the probe keeps the node on the peer.
	control.probeOnce(t.Context())
	if control.Active() != "10.20.1.1:7443" {
		t.Fatal("the node returned to an unreachable site")
	}
	// It recovers: the probe returns the node without a call to the local site.
	local.set(nil, true)
	control.probeOnce(t.Context())
	if control.Active() != "10.20.0.1:7443" || len(events) != 2 {
		t.Fatalf("the node did not return to the local site: %s %v", control.Active(), events)
	}
	if err := control.Close(); err != nil || !local.closed || !peer.closed {
		t.Fatalf("close: %v", err)
	}
}

func TestNodeControlSwitchWithOneAddressNeverMoves(t *testing.T) {
	only := &fakeControlTarget{err: status.Error(codes.Unavailable, "down")}
	control := newNodeControlSwitch([]string{"127.0.0.1:7443"}, []controlTarget{only}, time.Millisecond, time.Hour)
	for range 3 {
		control.Invoke(t.Context(), "/m", nil, nil)
		time.Sleep(2 * time.Millisecond)
	}
	if control.Active() != "127.0.0.1:7443" || only.count() != 3 {
		t.Fatal("a single address must keep being retried")
	}
}

func TestNodeReceiptEndpointAddressList(t *testing.T) {
	for name, tc := range map[string]struct {
		endpoint nodeReceiptEndpoint
		want     int
	}{
		"legacy single address": {nodeReceiptEndpoint{Address: "127.0.0.1:7443"}, 1},
		"list":                  {nodeReceiptEndpoint{Addresses: []string{"10.20.0.1:7443", "switchyard.example.test:7443"}}, 2},
		"address first":         {nodeReceiptEndpoint{Address: "10.20.0.1:7443", Addresses: []string{"10.20.0.1:7443", "10.20.1.1:7443"}}, 2},
		"address not first":     {nodeReceiptEndpoint{Address: "10.20.1.1:7443", Addresses: []string{"10.20.0.1:7443", "10.20.1.1:7443"}}, 0},
		"duplicate":             {nodeReceiptEndpoint{Addresses: []string{"10.20.0.1:7443", "10.20.0.1:7443"}}, 0},
		"no port":               {nodeReceiptEndpoint{Addresses: []string{"10.20.0.1"}}, 0},
		"empty":                 {nodeReceiptEndpoint{}, 0},
	} {
		list, err := tc.endpoint.controlAddresses()
		if (err == nil) != (tc.want > 0) || len(list) != tc.want {
			t.Errorf("%s: %v %v", name, list, err)
		}
	}
}

func TestEgressSwitchConfigTrustSet(t *testing.T) {
	scope := domain.NodeRecoveryScope{TenantID: "t", NodeID: "n", NamespaceID: "root"}
	key := func(b byte) string {
		return base64.RawURLEncoding.EncodeToString(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize)).Public().(ed25519.PublicKey))
	}
	config := nodeEgressSwitchConfig{Scope: scope, AuthorityPublicKey: key(1), AuthorityPublicKeys: []string{key(2), key(1)}}
	if signers := config.authoritySigners(); len(signers) != 2 || signers[0].PublicKey != key(1) || signers[1].PublicKey != key(2) {
		t.Fatalf("legacy key and list were not merged without duplicates: %+v", signers)
	}
	if len((nodeEgressSwitchConfig{Scope: scope}).authoritySigners()) != 0 {
		t.Fatal("no key must mean no trust")
	}
}

// fakeSite is one control plane's claim/report surface over a real gRPC
// listener, so the node connection, failover and receipt flow run end to end.
type fakeSite struct {
	v1.UnimplementedRoutedReceiptServiceServer
	t        *testing.T
	address  string
	server   *grpc.Server
	mu       sync.Mutex
	pending  []byte
	claims   int
	receipts []domain.EgressSwitchDirectiveReceipt
	// onStale lets the site renumber like the real issuer does.
	onStale func(accepted uint64) []byte
}

func (s *fakeSite) ClaimEgressSwitchDirective(context.Context, *v1.ClaimEgressSwitchDirectiveRequest) (*v1.ClaimEgressSwitchDirectiveResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.claims++
	return &v1.ClaimEgressSwitchDirectiveResponse{Directive: s.pending}, nil
}

func (s *fakeSite) ReportEgressSwitchDirective(_ context.Context, in *v1.ReportEgressSwitchDirectiveRequest) (*v1.ReportEgressSwitchDirectiveResponse, error) {
	var proof domain.SignedEgressSwitchDirectiveReceipt
	if json.Unmarshal(in.GetReceipt(), &proof) != nil {
		return nil, status.Error(codes.InvalidArgument, "bad receipt")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.receipts = append(s.receipts, proof.Receipt)
	if proof.Receipt.Result == domain.EgressSwitchDirectiveStale && s.onStale != nil {
		s.pending = s.onStale(proof.Receipt.AcceptedVersion)
	} else {
		s.pending = nil
	}
	return &v1.ReportEgressSwitchDirectiveResponse{}, nil
}

func (s *fakeSite) start() {
	listener, err := net.Listen("tcp", s.address)
	if err != nil {
		s.t.Fatal(err)
	}
	s.address = listener.Addr().String()
	s.server = grpc.NewServer()
	v1.RegisterRoutedReceiptServiceServer(s.server, s)
	go s.server.Serve(listener)
	s.t.Cleanup(s.server.Stop)
}

func (s *fakeSite) snapshot() (claims int, receipts []domain.EgressSwitchDirectiveReceipt) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.claims, append([]domain.EgressSwitchDirectiveReceipt(nil), s.receipts...)
}

// Two fake control planes, a node trusting both keys: stop the local one and
// the node claims from the peer within the limit; a same-version directive from
// the peer is applied once only, the peer renumbers from the stale receipt, and
// when the local site returns the node goes back to it.
func TestNodeClaimsFromThePeerAndReturnsWhenTheLocalSiteRecovers(t *testing.T) {
	const group = "0123456789abcdef"
	scope := domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "node", NamespaceID: "root"}
	plan := strings.Repeat("a", 64)
	now := time.Now().UTC()
	nodeKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	keyA := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, ed25519.SeedSize))
	keyB := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, ed25519.SeedSize))
	sign := func(key ed25519.PrivateKey, operation string, version uint64) []byte {
		t.Helper()
		signed, err := domain.SignEgressSwitchGroupDirective(domain.EgressSwitchGroupDirective{
			SchemaVersion: domain.EgressSwitchDirectiveVersion, TenantID: scope.TenantID, NodeID: scope.NodeID,
			NamespaceID: scope.NamespaceID, GroupID: group, PlanHash: plan, OperationID: operation, Version: version,
			Directive: domain.DefaultEgressSwitchDirective(), Clear: true,
			IssuedAt: now.Add(-time.Minute).Format(time.RFC3339Nano), ExpiresAt: now.Add(time.Minute).Format(time.RFC3339Nano)}, key)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(signed)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	local := &fakeSite{t: t, address: "127.0.0.1:0", pending: sign(keyA, "local-1", 1)}
	peer := &fakeSite{t: t, address: "127.0.0.1:0", pending: sign(keyB, "peer-1", 1)}
	peer.onStale = func(accepted uint64) []byte { return sign(keyB, "peer-1", accepted+1) }
	local.start()
	peer.start()

	var targets []controlTarget
	for _, address := range []string{local.address, peer.address} {
		connection, err := grpc.NewClient("passthrough:///"+address, grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			t.Fatal(err)
		}
		targets = append(targets, grpcControlTarget{connection})
	}
	control := newNodeControlSwitch([]string{local.address, peer.address}, targets, 200*time.Millisecond, 50*time.Millisecond)
	control.start()
	defer control.Close()

	engine := agent.EgressSwitchEngine{JournalDirectory: t.TempDir(), TenantID: scope.TenantID, NodeID: scope.NodeID,
		NamespaceID: scope.NamespaceID, Key: nodeKey}
	var out bytes.Buffer
	publicKey := func(key ed25519.PrivateKey) string {
		return base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	}
	watch := nodeEgressSwitchWatch{config: nodeEgressSwitchConfig{Scope: scope, PlanHash: plan,
		AuthorityPublicKeys: []string{publicKey(keyA), publicKey(keyB)}},
		program: domain.LinuxRoutedProgram{Selectors: []domain.LinuxSelectorGroup{{ID: group}}},
		key:     nodeKey, engine: engine, client: v1.NewRoutedReceiptServiceClient(control), out: json.NewEncoder(&out)}
	eventually := func(what string, done func() bool) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for !done() {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s; output: %s", what, out.String())
			}
			watch.claimDirective(t.Context())
			time.Sleep(20 * time.Millisecond)
		}
	}

	// The local site serves first and its directive is applied.
	eventually("the local directive", func() bool { _, r := local.snapshot(); return len(r) == 1 })
	if _, r := peer.snapshot(); len(r) != 0 {
		t.Fatal("the node claimed from two sites at once")
	}
	local.server.Stop()
	// The local site is down: within the limit the node claims from the peer.
	// Its version 1 is not above the node's version 1 and is reported stale.
	eventually("the stale report", func() bool {
		_, r := peer.snapshot()
		return len(r) >= 1 && r[0].Result == domain.EgressSwitchDirectiveStale
	})
	_, receipts := peer.snapshot()
	if receipts[0].AcceptedVersion != 1 || control.Active() != peer.address {
		t.Fatalf("stale receipt %+v, active %s", receipts[0], control.Active())
	}
	// The peer renumbers to version 2 and the node applies it.
	eventually("the renumbered directive", func() bool {
		_, r := peer.snapshot()
		return len(r) >= 2 && r[1].Result == domain.EgressSwitchDirectiveApplied && r[1].Version == 2
	})
	stored, err := engine.LoadEgressSwitchDirectives(plan)
	if err != nil || stored[group].Version != 2 || stored[group].OperationID != "peer-1" {
		t.Fatalf("node state: %+v %v", stored[group], err)
	}
	// The local site returns and the node goes back to it.
	local.mu.Lock()
	local.pending = nil
	local.mu.Unlock()
	local.start()
	if local.address == "" {
		t.Fatal("no address")
	}
	deadline := time.Now().Add(10 * time.Second)
	for control.Active() != targetAddress(control, 0) && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if control.Active() != targetAddress(control, 0) {
		t.Fatalf("the node did not return to the local site; output: %s", out.String())
	}
}

func targetAddress(control *nodeControlSwitch, index int) string { return control.addresses[index] }
