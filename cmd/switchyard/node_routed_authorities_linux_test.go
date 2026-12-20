//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/agent"
	"switchyard/internal/domain"
)

type fakeRoutedAuthorityClient struct {
	id         string
	readErr    error
	waitErr    error
	planErr    error
	cursor     etcd.RoutedNodeCursor
	readCalls  int
	waitCalls  int
	closeCalls int
}

func (f *fakeRoutedAuthorityClient) AuthorityID() string { return f.id }

func (f *fakeRoutedAuthorityClient) Read(context.Context) (etcd.RoutedNodeCursor, error) {
	f.readCalls++
	return f.cursor, f.readErr
}

func (f *fakeRoutedAuthorityClient) Wait(context.Context, int64) error {
	f.waitCalls++
	return f.waitErr
}

func (f *fakeRoutedAuthorityClient) ReadDependencyConflict(context.Context, domain.RoutedPlanPermit) (string, error) {
	return "", f.readErr
}

func (f *fakeRoutedAuthorityClient) ReadRoutedPlan(context.Context, etcd.RoutedPlanRequest) (etcd.RoutedAssignment, error) {
	return etcd.RoutedAssignment{}, f.planErr
}

func (f *fakeRoutedAuthorityClient) Close() { f.closeCalls++ }

type fakeRoutedReceiptClient struct {
	v1.RoutedReceiptServiceClient
	receipts  int
	conflicts int
}

func (f *fakeRoutedReceiptClient) RecordRoutedReceipt(context.Context, *v1.RecordRoutedReceiptRequest, ...grpc.CallOption) (*v1.RecordRoutedReceiptResponse, error) {
	f.receipts++
	return &v1.RecordRoutedReceiptResponse{}, nil
}

func (f *fakeRoutedReceiptClient) RecordRoutedConflict(context.Context, *v1.RecordRoutedConflictRequest, ...grpc.CallOption) (*v1.RecordRoutedConflictResponse, error) {
	f.conflicts++
	return &v1.RecordRoutedConflictResponse{}, nil
}

func TestResolvedRoutedAuthorities(t *testing.T) {
	cfgA := blockAuthorityConfig{Intent: serveETCD{Root: "/site-a"}, Recovery: serveRecovery{AuthorityID: "auth-a"}}
	cfgB := blockAuthorityConfig{Intent: serveETCD{Root: "/site-b"}, Recovery: serveRecovery{AuthorityID: "auth-b"}}

	// Single-site backward compatibility.
	got, err := resolvedRoutedAuthorities(nodeRoutedWatchConfig{Authority: cfgA})
	if err != nil || len(got) != 1 || got[0].Recovery.AuthorityID != "auth-a" {
		t.Fatalf("single-site config rejected: %v %v", got, err)
	}
	// Dual-site with aligned receipt authorities.
	got, err = resolvedRoutedAuthorities(nodeRoutedWatchConfig{
		Authority: cfgA, Authorities: []blockAuthorityConfig{cfgA, cfgB},
		Receipt: nodeReceiptEndpoint{AuthorityIDs: []string{"auth-a", "auth-b"}},
	})
	if err != nil || len(got) != 2 {
		t.Fatalf("dual-site config rejected: %v %v", got, err)
	}
	// Invalid cases.
	for name, cfg := range map[string]nodeRoutedWatchConfig{
		"empty":                 {},
		"duplicate":             {Authorities: []blockAuthorityConfig{cfgA, cfgA}},
		"missing authority id":  {Authorities: []blockAuthorityConfig{{Intent: serveETCD{Root: "/x"}}}},
		"head mismatch":         {Authority: cfgA, Authorities: []blockAuthorityConfig{cfgB, cfgA}},
		"receipt list mismatch": {Authorities: []blockAuthorityConfig{cfgA, cfgB}, Receipt: nodeReceiptEndpoint{AuthorityIDs: []string{"auth-b", "auth-a"}}},
		"too many control planes": {Authorities: []blockAuthorityConfig{
			{Intent: serveETCD{Root: "/1"}, Recovery: serveRecovery{AuthorityID: "1"}},
			{Intent: serveETCD{Root: "/2"}, Recovery: serveRecovery{AuthorityID: "2"}},
			{Intent: serveETCD{Root: "/3"}, Recovery: serveRecovery{AuthorityID: "3"}},
			{Intent: serveETCD{Root: "/4"}, Recovery: serveRecovery{AuthorityID: "4"}},
			{Intent: serveETCD{Root: "/5"}, Recovery: serveRecovery{AuthorityID: "5"}},
		}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := resolvedRoutedAuthorities(cfg); err == nil {
				t.Fatalf("invalid config %s was accepted", name)
			}
		})
	}
}

func TestRoutedAuthorityPoolFailoverAndFailback(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	a := &fakeRoutedAuthorityClient{id: "auth-a", cursor: etcd.RoutedNodeCursor{Revision: 10}}
	b := &fakeRoutedAuthorityClient{id: "auth-b", cursor: etcd.RoutedNodeCursor{Revision: 20}}
	clients := []*fakeRoutedAuthorityClient{a, b}

	registry, err := agent.OpenAuthorityRegistry(filepath.Join(t.TempDir(), "registry.json"), []string{"auth-a", "auth-b"}, "auth-a")
	if err != nil {
		t.Fatal(err)
	}
	sw := newNodeControlSwitch([]string{"10.20.0.1:443", "10.20.1.1:443"}, []controlTarget{&fakeControlTarget{}, &fakeControlTarget{}}, 15*time.Second, 10*time.Second)
	sw.bindAuthorities([]string{"auth-a", "auth-b"}, registry)

	pool := newRoutedAuthorityPool([]string{"auth-a", "auth-b"}, 15*time.Second, 10*time.Second,
		func(_ context.Context, index int) (routedAuthorityClient, error) {
			return clients[index], nil
		})
	pool.now = func() time.Time { return now }
	pool.setRegistry(registry)
	pool.setOnSwitch(func(_, to, reason string) {
		sw.SwitchToAuthority(to, reason)
	})
	defer pool.Close()

	if err := pool.Open(ctx); err != nil {
		t.Fatal(err)
	}
	if cursor, id, switched, err := pool.Read(ctx); err != nil || switched || id != "auth-a" || cursor.Revision != 10 {
		t.Fatalf("initial read unexpected: rev=%d id=%s switched=%t err=%v", cursor.Revision, id, switched, err)
	}
	if b.readCalls != 0 {
		t.Fatal("peer authority was queried while primary was healthy")
	}

	// Explicit permit rejection must never trigger failover.
	a.readErr = etcd.ErrRoutedPermit
	if _, _, switched, err := pool.Read(ctx); !errors.Is(err, etcd.ErrRoutedPermit) || switched {
		t.Fatalf("permit rejection triggered failover: switched=%t err=%v", switched, err)
	}
	now = now.Add(30 * time.Second)
	if _, _, switched, _ := pool.Read(ctx); switched || pool.ActiveAuthorityID() != "auth-a" {
		t.Fatal("repeated permit rejection triggered failover")
	}

	// Sustained unavailability before failoverAfter stays on auth-a.
	a.readErr = status.Error(codes.Unavailable, "site-a down")
	if _, _, switched, _ := pool.Read(ctx); switched {
		t.Fatal("first unavailable error switched too early")
	}
	now = now.Add(14 * time.Second)
	if _, _, switched, _ := pool.Read(ctx); switched || pool.ActiveAuthorityID() != "auth-a" {
		t.Fatal("switched before failoverAfter elapsed")
	}
	// After failoverAfter elapses, move to auth-b and align registry + control switch.
	now = now.Add(2 * time.Second)
	if _, _, switched, _ := pool.Read(ctx); !switched || pool.ActiveAuthorityID() != "auth-b" {
		t.Fatalf("failed to fail over to auth-b: switched=%t active=%s", switched, pool.ActiveAuthorityID())
	}
	if registry.Active() != "auth-b" || sw.Active() != "10.20.1.1:443" {
		t.Fatalf("registry/control switch did not follow failover: registry=%s control=%s", registry.Active(), sw.Active())
	}
	if cursor, id, switched, err := pool.Read(ctx); err != nil || switched || id != "auth-b" || cursor.Revision != 20 {
		t.Fatalf("read after failover unexpected: rev=%d id=%s switched=%t err=%v", cursor.Revision, id, switched, err)
	}

	// Probe while auth-a is still down keeps auth-b active.
	now = now.Add(11 * time.Second)
	if pool.ProbePreferred(ctx) || pool.ActiveAuthorityID() != "auth-b" {
		t.Fatal("failed back while auth-a was still unavailable")
	}
	// Once auth-a recovers, ProbePreferred fails back and realigns registry + control switch.
	a.readErr = nil
	now = now.Add(11 * time.Second)
	if !pool.ProbePreferred(ctx) || pool.ActiveAuthorityID() != "auth-a" {
		t.Fatal("did not fail back to recovered preferred authority")
	}
	if registry.Active() != "auth-a" || sw.Active() != "10.20.0.1:443" {
		t.Fatalf("registry/control switch did not follow failback: registry=%s control=%s", registry.Active(), sw.Active())
	}

	// Wait failure switches after failoverAfter, while canceled ctx does not.
	a.waitErr = etcd.ErrRoutedWatchClosed
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if switched, _ := pool.Wait(canceled, 10); switched {
		t.Fatal("canceled watch wait counted as authority failure")
	}
	if switched, _ := pool.Wait(ctx, 10); switched {
		t.Fatal("first watch error switched too early")
	}
	now = now.Add(16 * time.Second)
	if switched, _ := pool.Wait(ctx, 10); !switched || pool.ActiveAuthorityID() != "auth-b" {
		t.Fatal("sustained watch failure did not fail over to auth-b")
	}
}

func TestRoutedAuthorityPoolStartupFallbackAndIdentityMismatch(t *testing.T) {
	b := &fakeRoutedAuthorityClient{id: "auth-b", cursor: etcd.RoutedNodeCursor{Revision: 7}}
	registry, err := agent.OpenAuthorityRegistry(filepath.Join(t.TempDir(), "registry.json"), []string{"auth-a", "auth-b"}, "auth-a")
	if err != nil {
		t.Fatal(err)
	}
	pool := newRoutedAuthorityPool([]string{"auth-a", "auth-b"}, 15*time.Second, 10*time.Second,
		func(_ context.Context, index int) (routedAuthorityClient, error) {
			if index == 0 {
				return nil, status.Error(codes.Unavailable, "primary down")
			}
			return b, nil
		})
	pool.setRegistry(registry)
	defer pool.Close()
	if err := pool.Open(context.Background()); err != nil {
		t.Fatalf("startup failed when peer was reachable: %v", err)
	}
	if pool.ActiveAuthorityID() != "auth-b" || registry.Active() != "auth-b" {
		t.Fatalf("startup did not select reachable peer: active=%s registry=%s", pool.ActiveAuthorityID(), registry.Active())
	}

	mismatch := newRoutedAuthorityPool([]string{"auth-a"}, 15*time.Second, 10*time.Second,
		func(context.Context, int) (routedAuthorityClient, error) {
			return &fakeRoutedAuthorityClient{id: "wrong"}, nil
		})
	if err := mismatch.Open(context.Background()); err == nil {
		t.Fatal("startup accepted authority identity mismatch")
	}
}

func TestNodeRoutedWatchCrossAuthorityReceiptAndConflict(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	scope := domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "node", NamespaceID: "ns"}
	signer := domain.NodeRecoverySigner{Scope: scope, PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	digest := strings.Repeat("a", 64)
	permit := domain.RoutedPlanPermit{
		TenantID: scope.TenantID, NodeID: scope.NodeID, NamespaceID: scope.NamespaceID,
		OperationID: "op-1", NodeFence: 1, TargetRevision: 1, ReleaseResourceID: "policy", ReleaseWorkID: "work-1",
		PlanHash: digest, ArtifactDigest: digest, AuthorityEpoch: "a-e1", AuthorityGeneration: 1,
		ExpiresAt: time.Now().Add(-time.Minute).UTC().Format(time.RFC3339),
		Leases:    domain.RoutedPlanLeases{Prerouting: "pre", Forwarding: "fwd", Egresses: []string{"eg"}},
	}
	signedA, err := domain.SignRoutedInstallation(domain.RoutedInstallation{
		SchemaVersion: domain.RoutedReceiptVersion, AuthorityID: "auth-a", Permit: permit,
		GuardDigest: digest, ClassifierDigest: digest, RouteDigest: digest,
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	receiver := &fakeRoutedReceiptClient{}
	var out bytes.Buffer
	pool := newRoutedAuthorityPool([]string{"auth-a", "auth-b"}, 15*time.Second, 10*time.Second,
		func(context.Context, int) (routedAuthorityClient, error) {
			return &fakeRoutedAuthorityClient{id: "auth-b"}, nil
		})
	w := &nodeRoutedWatch{
		config: nodeRoutedWatchConfig{
			Scope: scope,
			RoutedExecutor: agent.RoutedExecutor{
				JournalDirectory: filepath.Join(t.TempDir(), "missing"),
			},
		},
		sources:  pool,
		receiver: receiver,
		key:      key,
		signer:   signer,
		output:   json.NewEncoder(&out),
	}

	// Same request confirmed under auth-a must NOT suppress reconciliation under auth-b.
	req := etcd.RoutedPlanRequest{
		TenantID: scope.TenantID, NodeID: scope.NodeID, NamespaceID: scope.NamespaceID,
		OperationID: permit.OperationID, NodeFence: permit.NodeFence, Leases: permit.Leases,
	}
	w.confirmed, w.confirmedAuthority = &req, "auth-a"
	w.pending = &signedA
	if _, err := w.reconcile(context.Background(), "auth-b", &req); err != nil {
		t.Fatal(err)
	}
	if w.confirmedAuthority != "auth-a" || receiver.receipts != 0 {
		t.Fatal("reconcile reused auth-a receipt/confirmation for auth-b")
	}

	// Trusted stored receipt from auth-a is NOT treated as an exact expired replay for auth-b.
	// (Also sanity-check direct signature verification uses stored AuthorityID.)
	if err := signedA.Verify(signedA.Installation.AuthorityID, signer); err != nil {
		t.Fatal(err)
	}
	if !w.trustsAuthority("auth-a") || !w.trustsAuthority("auth-b") || w.trustsAuthority("stranger") {
		t.Fatal("watch trust set mismatch")
	}

	// After switching authorities, resetAuthorityCursor clears cached confirmation and pending receipt.
	w.resetAuthorityCursor()
	if w.confirmed != nil || w.confirmedAuthority != "" || w.pending != nil {
		t.Fatal("resetAuthorityCursor left stale authority state")
	}
}
