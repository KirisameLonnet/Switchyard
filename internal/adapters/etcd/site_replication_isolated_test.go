//go:build linux && switchyard_isolated_test

package etcd

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	pb "switchyard/api/switchyard/sitereplication/v1"
	"switchyard/internal/domain"
	"switchyard/internal/sitereplication"
	"switchyard/internal/sitereplication/grpctransport"
)

const siteTestRoot = "/switchyard-site-test"

type replSite struct {
	name   string
	client *clientv3.Client
	store  *Store
	sidecs *SiteReplicationStore
	rep    *sitereplication.Replicator
	mu     sync.Mutex
	events []sitereplication.Event
}

func (s *replSite) count(kind sitereplication.EventKind) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, e := range s.events {
		if e.Kind == kind {
			n++
		}
	}
	return n
}

func newReplSite(t *testing.T, name, peer string) *replSite {
	t.Helper()
	client := sandboxEtcd(t)
	base, err := NewCommitStore(client, siteTestRoot)
	if err != nil {
		t.Fatal(err)
	}
	store := base.WithSiteID(name)
	sc, err := NewSiteReplicationStore(store)
	if err != nil {
		t.Fatal(err)
	}
	s := &replSite{name: name, client: client, store: store, sidecs: sc}
	s.rep, err = sitereplication.New(sitereplication.Config{Site: name, Peer: peer, Root: siteTestRoot,
		ReconcileInterval: 300 * time.Millisecond, RetryInterval: 50 * time.Millisecond, HeartbeatInterval: 50 * time.Millisecond,
		OnEvent: func(e sitereplication.Event) { s.mu.Lock(); s.events = append(s.events, e); s.mu.Unlock() }}, sc)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (s *replSite) put(t *testing.T, key, value string) {
	t.Helper()
	if _, err := s.client.Put(t.Context(), key, value); err != nil {
		t.Fatal(err)
	}
}

func (s *replSite) get(t *testing.T, key string) (string, int64) {
	t.Helper()
	reply, err := s.client.Get(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	if len(reply.Kvs) == 0 {
		return "<absent>", 0
	}
	return string(reply.Kvs[0].Value), reply.Kvs[0].ModRevision
}

// dump returns every object under the prefix.
func (s *replSite) dump(t *testing.T, prefix string) map[string]string {
	t.Helper()
	reply, err := s.client.Get(t.Context(), prefix, clientv3.WithPrefix())
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, kv := range reply.Kvs {
		out[string(kv.Key)] = string(kv.Value)
	}
	return out
}

type link struct {
	down atomic.Bool
}

type gate struct {
	sitereplication.Peer
	link *link
}

var errLinkDown = errors.New("link down")

func (g gate) Hello(ctx context.Context, h sitereplication.Hello) (sitereplication.Hello, error) {
	if g.link.down.Load() {
		return sitereplication.Hello{}, errLinkDown
	}
	return g.Peer.Hello(ctx, h)
}
func (g gate) Push(ctx context.Context, e []sitereplication.Entry) ([]sitereplication.Result, error) {
	if g.link.down.Load() {
		return nil, errLinkDown
	}
	return g.Peer.Push(ctx, e)
}
func (g gate) Summary(ctx context.Context) ([]sitereplication.SummaryEntry, error) {
	if g.link.down.Load() {
		return nil, errLinkDown
	}
	return g.Peer.Summary(ctx)
}
func (g gate) Fetch(ctx context.Context, k []string) ([]sitereplication.Entry, error) {
	if g.link.down.Load() {
		return nil, errLinkDown
	}
	return g.Peer.Fetch(ctx, k)
}

// startPair runs both replicators over an in-process link that the test can cut.
func startPair(t *testing.T) (*replSite, *replSite, *link) {
	t.Helper()
	a, b := newReplSite(t, "dorm", "office"), newReplSite(t, "office", "dorm")
	l := &link{}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		a.rep.Run(ctx, gate{sitereplication.LoopbackPeer{Remote: b.rep.Receiver()}, l})
	}()
	go func() {
		defer wg.Done()
		b.rep.Run(ctx, gate{sitereplication.LoopbackPeer{Remote: a.rep.Receiver()}, l})
	}()
	t.Cleanup(func() { cancel(); wg.Wait() })
	return a, b, l
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if ok() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("not reached: %s", what)
}

func intentObject(tenant, resource, leaf string) string {
	return siteTestRoot + "/tenants/" + component(tenant) + "/resources/" + component(resource) + "/" + leaf
}

func TestSiteReplicationConvergesObjectsWrittenAtDifferentSites(t *testing.T) {
	a, b, _ := startPair(t)
	k1, k2 := intentObject("t", "from-dorm", "current"), intentObject("t", "from-office", "current")
	a.put(t, k1, `{"revision":1}`)
	b.put(t, k2, `{"revision":1}`)
	eventually(t, "both objects at both sites", func() bool {
		v1, _ := b.get(t, k1)
		v2, _ := a.get(t, k2)
		return v1 == `{"revision":1}` && v2 == `{"revision":1}`
	})
	// A replicated write must not echo: the revisions stay put and nothing conflicts.
	_, r1 := b.get(t, k1)
	_, r2 := a.get(t, k2)
	time.Sleep(1500 * time.Millisecond)
	if _, now := b.get(t, k1); now != r1 {
		t.Fatalf("replicated object was rewritten at the receiver: %d -> %d", r1, now)
	}
	if _, now := a.get(t, k2); now != r2 {
		t.Fatalf("replicated object was rewritten at the receiver: %d -> %d", r2, now)
	}
	for _, s := range []*replSite{a, b} {
		if cs, err := s.rep.Conflicts(t.Context()); err != nil || len(cs) != 0 {
			t.Fatalf("%s conflicts %v %v", s.name, cs, err)
		}
	}
	// The sidecar carries the origin and a vector with the origin's component only.
	meta, err := b.sidecs.ListMeta(t.Context())
	if err != nil || meta[k1].Origin != "dorm" || len(meta[k1].VV) != 1 || meta[k1].VV["dorm"] == 0 {
		t.Fatalf("meta %+v %v", meta[k1], err)
	}
	// A local-only key stays local.
	fence := siteTestRoot + "/tenants/" + component("t") + "/auth/fence"
	a.put(t, fence, "local")
	time.Sleep(600 * time.Millisecond)
	if v, _ := b.get(t, fence); v != "<absent>" {
		t.Fatal("site-local key crossed sites")
	}
	// An update dominates; a delete replicates as a tombstone and is reclaimed after acknowledgement.
	a.put(t, k1, `{"revision":2}`)
	eventually(t, "update", func() bool { v, _ := b.get(t, k1); return v == `{"revision":2}` })
	if _, err := b.client.Delete(t.Context(), k1); err != nil {
		t.Fatal(err)
	}
	eventually(t, "delete and tombstone reclamation", func() bool {
		v, _ := a.get(t, k1)
		ma, _ := a.sidecs.ListMeta(t.Context())
		mb, _ := b.sidecs.ListMeta(t.Context())
		_, ta := ma[k1]
		_, tb := mb[k1]
		return v == "<absent>" && !ta && !tb
	})
}

func TestSiteReplicationPartitionedEditsConflictAndResolveToOneVersion(t *testing.T) {
	a, b, l := startPair(t)
	key := intentObject("t", "shared", "current")
	a.put(t, key, "base")
	eventually(t, "base replicated", func() bool { v, _ := b.get(t, key); return v == "base" })
	// Let the sidecar of the receiver settle before the partition.
	time.Sleep(500 * time.Millisecond)
	l.down.Store(true)
	eventually(t, "peer loss reported", func() bool {
		return a.count(sitereplication.EventPeerUnreachable) > 0 && b.count(sitereplication.EventPeerUnreachable) > 0
	})
	a.put(t, key, "dorm-edit")
	b.put(t, key, "office-edit")
	time.Sleep(300 * time.Millisecond)
	l.down.Store(false)
	eventually(t, "conflict at both sites", func() bool {
		ca, _ := a.rep.Conflicts(t.Context())
		cb, _ := b.rep.Conflicts(t.Context())
		return len(ca) == 1 && len(cb) == 1
	})
	if v, _ := a.get(t, key); v != "dorm-edit" {
		t.Fatalf("dorm lost its version: %q", v)
	}
	if v, _ := b.get(t, key); v != "office-edit" {
		t.Fatalf("office lost its version: %q", v)
	}
	cs, _ := a.rep.Conflicts(t.Context())
	if string(cs[0].Local.Value) != "dorm-edit" || string(cs[0].Remote.Value) != "office-edit" {
		t.Fatalf("conflict %+v", cs[0])
	}
	if a.count(sitereplication.EventConflictDetected) != 1 || b.count(sitereplication.EventConflictDetected) != 1 {
		t.Fatal("conflict not reported exactly once per site")
	}
	if err := a.rep.Resolve(t.Context(), sitereplication.Resolution{Key: key, Choice: sitereplication.Custom, Value: []byte("agreed")}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "resolution at both sites", func() bool {
		va, _ := a.get(t, key)
		vb, _ := b.get(t, key)
		ca, _ := a.rep.Conflicts(t.Context())
		cb, _ := b.rep.Conflicts(t.Context())
		return va == "agreed" && vb == "agreed" && len(ca) == 0 && len(cb) == 0
	})
	ma, _ := a.sidecs.ListMeta(t.Context())
	mb, _ := b.sidecs.ListMeta(t.Context())
	if sitereplication.Compare(ma[key].VV, mb[key].VV) != sitereplication.Equal {
		t.Fatalf("vectors differ: %v %v", ma[key].VV, mb[key].VV)
	}
}

func TestSiteReplicationDeleteAgainstEditIsReported(t *testing.T) {
	a, b, l := startPair(t)
	key := intentObject("t", "doomed", "current")
	a.put(t, key, "base")
	eventually(t, "base replicated", func() bool { v, _ := b.get(t, key); return v == "base" })
	time.Sleep(500 * time.Millisecond)
	l.down.Store(true)
	time.Sleep(200 * time.Millisecond)
	if _, err := a.client.Delete(t.Context(), key); err != nil {
		t.Fatal(err)
	}
	b.put(t, key, "edited")
	time.Sleep(300 * time.Millisecond)
	l.down.Store(false)
	eventually(t, "conflict at both sites", func() bool {
		ca, _ := a.rep.Conflicts(t.Context())
		cb, _ := b.rep.Conflicts(t.Context())
		return len(ca) == 1 && len(cb) == 1
	})
	if v, _ := a.get(t, key); v != "<absent>" {
		t.Fatalf("dorm resurrected the object: %q", v)
	}
	if v, _ := b.get(t, key); v != "edited" {
		t.Fatalf("office lost its edit: %q", v)
	}
}

func TestSiteReplicationAppendRecordsFromBothSidesOfAPartitionMergeOnce(t *testing.T) {
	a, b, l := startPair(t)
	scope := domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "node", NamespaceID: "root"}
	const plan, group = "p", "0123456789abcdef"
	history := func(site string, seq uint64) string {
		return egressSwitchHistoryKeyAt(siteTestRoot, site, scope, plan, group, seq)
	}
	prefix := egressSwitchObservationKey(siteTestRoot, scope, plan, group) + "/history/"
	l.down.Store(true)
	time.Sleep(200 * time.Millisecond)
	for seq := uint64(1); seq <= 5; seq++ {
		a.put(t, history("dorm", seq), fmt.Sprintf("dorm-%d", seq))
		b.put(t, history("office", seq), fmt.Sprintf("office-%d", seq))
	}
	// The same observation reported to both sites during the partition.
	a.put(t, history("dorm", 9), "shared-9")
	l.down.Store(false)
	eventually(t, "merged at both sites", func() bool {
		da, db := a.dump(t, prefix), b.dump(t, prefix)
		return len(da) == 11 && len(db) == 11
	})
	da, db := a.dump(t, prefix), b.dump(t, prefix)
	for k, v := range da {
		if db[k] != v {
			t.Fatalf("sites differ at %s: %q vs %q", k, v, db[k])
		}
	}
	for _, s := range []*replSite{a, b} {
		if cs, _ := s.rep.Conflicts(t.Context()); len(cs) != 0 {
			t.Fatalf("append records conflicted at %s: %v", s.name, cs)
		}
	}
	// Retention pruning is local: a site that prunes does not delete the other's records.
	if _, err := a.client.Delete(t.Context(), history("office", 1)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1200 * time.Millisecond)
	if v, _ := b.get(t, history("office", 1)); v != "office-1" {
		t.Fatal("a local prune deleted the peer's record")
	}
	if v, _ := a.get(t, history("office", 1)); v != "<absent>" {
		t.Fatal("pruned record came back")
	}
}

func TestSiteReplicationReconnectReconcilesEverythingWrittenWhileDown(t *testing.T) {
	a, b, l := startPair(t)
	l.down.Store(true)
	time.Sleep(200 * time.Millisecond)
	want := map[string]string{}
	for i := range 30 {
		k := intentObject("t", fmt.Sprintf("r%02d", i), "current")
		v := fmt.Sprintf("v%d", i)
		want[k] = v
		if i%2 == 0 {
			a.put(t, k, v)
		} else {
			b.put(t, k, v)
		}
	}
	l.down.Store(false)
	eventually(t, "full reconciliation", func() bool {
		for k, v := range want {
			if got, _ := a.get(t, k); got != v {
				return false
			}
			if got, _ := b.get(t, k); got != v {
				return false
			}
		}
		return true
	})
}

func TestSiteReplicationLegacyUnqualifiedRecordsStayReadable(t *testing.T) {
	// A single-site store (no site) keeps the old key shape.
	scope := domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "node", NamespaceID: "root"}
	legacy := egressSwitchHistoryKeyAt(siteTestRoot, "", scope, "p", "g", 7)
	if legacy != egressSwitchHistoryKey(siteTestRoot, scope, "p", "g", 7) || legacy[len(legacy)-20:] != "00000000000000000007" {
		t.Fatalf("legacy key changed: %s", legacy)
	}
	qualified := egressSwitchHistoryKeyAt(siteTestRoot, "dorm", scope, "p", "g", 7)
	if qualified <= legacy || qualified[:len(legacy)] != legacy {
		t.Fatalf("a site qualified key must sort with its sequence: %s vs %s", qualified, legacy)
	}
}

func TestSiteReplicationOverMutualTLS(t *testing.T) {
	a, b := newReplSite(t, "dorm", "office"), newReplSite(t, "office", "dorm")
	ca, caKey := testCA(t)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	serverCert := testLeaf(t, ca, caKey, "office")
	clientCert := testLeaf(t, ca, caKey, "dorm")
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	t.Cleanup(func() { cancel(); wg.Wait() })
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = grpctransport.NewServer(b.rep).ServeTLS(ctx, lis, &tls.Config{MinVersion: tls.VersionTLS12,
			Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool})
	}()
	client, err := grpctransport.Dial("dorm", lis.Addr().String(), &tls.Config{MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{clientCert}, RootCAs: pool, ServerName: "office"})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	key := intentObject("t", "over-tls", "current")
	a.put(t, key, "hello")
	if _, err := a.rep.Observe(t.Context(), key); err != nil {
		t.Fatal(err)
	}
	if err := a.rep.Reconcile(t.Context(), client); err != nil {
		t.Fatal(err)
	}
	if v, _ := b.get(t, key); v != "hello" {
		t.Fatalf("value over TLS: %q", v)
	}
	// A peer without a client certificate from the right CA is refused.
	other, otherKey := testCA(t)
	rogue, err := grpctransport.Dial("dorm", lis.Addr().String(), &tls.Config{MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{testLeaf(t, other, otherKey, "dorm")}, RootCAs: pool, ServerName: "office"})
	if err != nil {
		t.Fatal(err)
	}
	defer rogue.Close()
	if _, err := rogue.Hello(t.Context(), sitereplication.Hello{Site: "dorm", Protocol: sitereplication.ProtocolVersion}); err == nil {
		t.Fatal("a peer from another CA was accepted")
	}
	// An incompatible protocol version is refused with a distinct error and reported.
	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{clientCert}, RootCAs: pool, ServerName: "office"})))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, err = pb.NewSiteReplicationClient(conn).Hello(t.Context(), &pb.HelloRequest{SiteId: "dorm", ProtocolVersion: sitereplication.ProtocolVersion + 1})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("incompatible protocol: %v", err)
	}
	if b.count(sitereplication.EventProtocolRefused) != 1 || !b.rep.Status().ProtocolRefused {
		t.Fatal("refusal not reported")
	}
}

func testCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "site test ca"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func testLeaf(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, name string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
