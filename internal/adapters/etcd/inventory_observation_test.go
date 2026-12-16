package etcd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
)

func TestInventoryObservationsUseIndependentAuthority(t *testing.T) {
	fixture := newInventoryAuthorityFixture(t)
	node := fixture.scope.NodeRecoveryScope
	source := fixture.source
	start := time.Now().UTC().Add(-10 * time.Second)
	boot := uuid.NewString()
	sample := fixture.observation(t, boot, "", 1, start)
	if got, err := fixture.store.LookupInventoryObservation(fixture.ctx, fixture.scope, source); err != nil ||
		got.Freshness != domain.InventoryUnknown || got.LastObservation != nil {
		t.Fatalf("empty inventory implied a known status: %+v, %v", got, err)
	}
	reject := func(from domain.NodeRecoveryScope, proof domain.SignedInventoryObservation, want error) {
		t.Helper()
		if err := fixture.store.RecordInventoryObservation(fixture.ctx, from, proof); !errors.Is(err, want) {
			t.Fatalf("invalid observation returned %v, expected %v", err, want)
		}
	}
	allow := func(proof domain.SignedInventoryObservation) {
		t.Helper()
		if err := fixture.store.RecordInventoryObservation(fixture.ctx, node, proof); err != nil {
			t.Fatalf("could not publish exact native observation: %v", err)
		}
	}
	otherNode := node
	otherNode.TenantID = "other-tenant"
	reject(otherNode, sample, domain.ErrInventoryObservation)
	badHash := sample
	badHash.Observation.SnapshotHash = strings.Repeat("f", 64)
	reject(node, badHash, domain.ErrInventoryObservation)
	unsignedChange := sample
	unsignedChange.Observation.Source.NativeKey = "wrong-collector"
	reject(node, unsignedChange, domain.ErrInventoryObservation)
	wrongEpoch := sample.Observation
	wrongEpoch.AuthorityEpoch = "different-epoch"
	reject(node, fixture.sign(t, wrongEpoch), domain.ErrInventoryObservation)
	reject(node, fixture.observation(t, boot, "", 2, start), ErrInventorySequence)

	allow(sample)
	keys := inventoryKeys(fixture.root, fixture.scope, source)
	currentRevision := func() int64 {
		t.Helper()
		raw, err := fixture.primary.Get(fixture.ctx, keys.current)
		if err != nil || len(raw.Kvs) != 1 {
			t.Fatalf("could not read accepted proof revision: %v", err)
		}
		return raw.Kvs[0].ModRevision
	}
	firstRevision := currentRevision()
	allow(sample)
	if currentRevision() != firstRevision {
		t.Fatal("exact retry wrote or refreshed an already accepted proof")
	}
	check := func(scope domain.InventoryObservationScope, source domain.InventorySource, status domain.InventoryFreshness, want domain.InventoryObservation) {
		t.Helper()
		view, err := fixture.store.LookupInventoryObservation(fixture.ctx, scope, source)
		if err != nil || view.Freshness != status ||
			status == domain.InventoryUnknown && view.LastObservation != nil ||
			status != domain.InventoryUnknown && (view.LastObservation == nil || view.LastObservation.Observation.Sequence != want.Sequence ||
				view.LastObservation.Observation.BootID != want.BootID || view.LastObservation.Observation.SnapshotHash != want.SnapshotHash ||
				view.LastObservation.Observation.ObservedAt != want.ObservedAt) {
			t.Fatalf("unexpected inventory view: %+v, %v", view, err)
		}
	}
	check(fixture.scope, source, domain.InventoryFresh, sample.Observation)
	otherPoint := fixture.scope
	otherPoint.IngressPointID = "other-point"
	check(otherPoint, source, domain.InventoryUnknown, domain.InventoryObservation{})
	otherNamespace := fixture.scope
	otherNamespace.NamespaceID = "other-namespace"
	if view, err := fixture.store.LookupInventoryObservation(fixture.ctx, otherNamespace, source); view.Freshness != domain.InventoryUnknown ||
		view.LastObservation != nil || !errors.Is(err, domain.ErrInventoryObservation) {
		t.Fatalf("inventory leaked through an unregistered node scope: %+v, %v", view, err)
	}
	otherSource := source
	otherSource.NativeKey = "other-configured-source"
	check(fixture.scope, otherSource, domain.InventoryUnknown, domain.InventoryObservation{})

	advancedObs := fixture.observation(t, boot, "", 3, start.Add(time.Second)).Observation
	advancedObs.Snapshot.Interfaces[0].NativeName = "renamed0"
	advancedObs.SnapshotHash = hashInventorySnapshot(t, advancedObs.Snapshot)
	advanced := fixture.sign(t, advancedObs)
	allow(advanced)
	reject(node, sample, ErrInventorySequence)
	reject(node, fixture.observation(t, boot, "", 3, start.Add(2*time.Second)), ErrInventorySequence)
	reject(node, fixture.observation(t, boot, "", 4, start), ErrInventorySequence)
	check(fixture.scope, source, domain.InventoryFresh, advanced.Observation)
	t.Log("approved complete snapshots preserve the assigned interface ID through native rename and reject unauthorized scope, signature, hash, sequence and time")

	// Keep the old confirmed sample visible when its actual lifetime elapses.
	stale := fixture.observation(t, boot, "", 1, time.Now().UTC().Add(-domain.InventorySnapshotLifetime+3*time.Second)).Observation
	stale.Scope = otherPoint
	staleProof := fixture.sign(t, stale)
	allow(staleProof)
	check(otherPoint, source, domain.InventoryFresh, stale)
	timer := time.NewTimer(time.Until(stale.Time().Add(domain.InventorySnapshotLifetime)) + 10*time.Millisecond)
	defer timer.Stop()
	select {
	case <-fixture.ctx.Done():
		t.Fatal(fixture.ctx.Err())
	case <-timer.C:
	}
	check(otherPoint, source, domain.InventoryStale, stale)
	allow(staleProof)
	check(otherPoint, source, domain.InventoryStale, stale)
	expired := stale
	expired.Source.NativeKey = "never-observed"
	reject(node, fixture.sign(t, expired), ErrInventorySequence)

	secondary := fixture.observation(t, boot, "", 1, start.Add(2*time.Second)).Observation
	secondary.Scope = otherPoint
	secondary.Source = otherSource
	secondarySigned := fixture.sign(t, secondary)
	allow(secondarySigned)
	check(otherPoint, otherSource, domain.InventoryFresh, secondary)

	bootB, bootC := uuid.NewString(), uuid.NewString()
	reject(node, fixture.observation(t, bootB, "", 1, start.Add(3*time.Second)), ErrInventorySequence)
	reject(node, fixture.observation(t, bootB, boot, 2, start.Add(3*time.Second)), ErrInventorySequence)
	candidates := []domain.SignedInventoryObservation{
		fixture.observation(t, bootB, boot, 1, start.Add(3*time.Second)),
		fixture.observation(t, bootC, boot, 1, start.Add(4*time.Second)),
	}
	winner := acceptOneNewInventoryBoot(t, fixture, candidates)
	check(fixture.scope, source, domain.InventoryFresh, winner.Observation)
	check(otherPoint, otherSource, domain.InventoryStale, secondary)
	reject(node, secondarySigned, ErrInventorySequence)
	delayed := secondary
	delayed.Sequence = 3
	delayed.ObservedAt = start.Add(5 * time.Second).Format(time.RFC3339Nano)
	reject(node, fixture.sign(t, delayed), ErrInventorySequence)
	resumed := delayed
	resumed.BootID, resumed.PreviousBootID, resumed.Sequence = winner.Observation.BootID, boot, 1
	allow(fixture.sign(t, resumed))
	check(otherPoint, otherSource, domain.InventoryFresh, resumed)
	reject(node, fixture.observation(t, boot, winner.Observation.BootID, 1, start.Add(5*time.Second)), ErrInventorySequence)
	emptyObs := fixture.observation(t, winner.Observation.BootID, boot, 2, start.Add(5*time.Second)).Observation
	emptyObs.Snapshot.Visibility = domain.SubjectAggregate
	emptyObs.Snapshot.Interfaces = []domain.InventoryInterface{}
	emptyObs.SnapshotHash = hashInventorySnapshot(t, emptyObs.Snapshot)
	allow(fixture.sign(t, emptyObs))
	check(fixture.scope, source, domain.InventoryFresh, emptyObs)
	view, err := fixture.store.LookupInventoryObservation(fixture.ctx, fixture.scope, source)
	if err != nil || view.LastObservation == nil || view.LastObservation.Observation.Snapshot.Visibility != domain.SubjectAggregate ||
		len(view.LastObservation.Observation.Snapshot.Interfaces) != 0 {
		t.Fatalf("empty complete aggregate snapshot did not replace earlier observation: %+v, %v", view, err)
	}
	rolePrefix := fixture.root + "/tenants/" + component(node.TenantID) + "/inventory/ingress-subjects/"
	if roles, err := fixture.primary.Get(fixture.ctx, rolePrefix, clientv3.WithPrefix()); err != nil || len(roles.Kvs) != 0 {
		t.Fatalf("inventory observation wrote roles: %v", err)
	}
	t.Log("two racing full boot transitions had one winner, node restart retired another ingress source immediately, and a full snapshot rejoined it without creating any role")

	// Loss of one key must never look like a new, unobserved stream.
	if _, err := fixture.primary.Delete(fixture.ctx, keys.current); err != nil {
		t.Fatal(err)
	}
	if corrupt, err := fixture.store.LookupInventoryObservation(fixture.ctx, fixture.scope, source); corrupt.Freshness != domain.InventoryUnknown ||
		corrupt.LastObservation != nil || !errors.Is(err, ErrInventoryState) {
		t.Fatalf("partial history did not fail closed: %+v, %v", corrupt, err)
	}
	reject(node, fixture.observation(t, uuid.NewString(), "", 1, start.Add(6*time.Second)), ErrInventoryState)

	maintenance, err := LoadWriterMaintenance(fixture.ctx, fixture.authority, fixture.headKey, fixture.authorityID, fixture.head.AuthorityID, fixture.head.Epoch, Timeouts{})
	if err != nil {
		t.Fatal(err)
	}
	if err := maintenance.Enter(fixture.ctx, fixture.primary, fixture.root); err != nil {
		t.Fatal(err)
	}
	reject(node, staleProof, ErrWriterClosed)
	if closed, err := fixture.store.LookupInventoryObservation(fixture.ctx, otherPoint, source); closed.Freshness != domain.InventoryUnknown ||
		closed.LastObservation != nil || !errors.Is(err, ErrWriterClosed) {
		t.Fatalf("old instance continued serving after independent maintenance: %+v, %v", closed, err)
	}
	t.Log("actual expiration remained stale on exact replay; torn records and independent authority maintenance returned unknown without reusing history")
}

type inventoryAuthorityFixture struct {
	ctx                context.Context
	authority, primary *clientv3.Client
	root, headKey      string
	authorityID        uint64
	head               WriterHead
	store              *Store
	scope              domain.InventoryObservationScope
	source             domain.InventorySource
	signing            ed25519.PrivateKey
}

func newInventoryAuthorityFixture(t *testing.T) inventoryAuthorityFixture {
	t.Helper()
	return newInventoryAuthorityFixtureForNode(t, "router")
}

func newInventoryAuthorityFixtureForNode(t *testing.T, nodeID string) inventoryAuthorityFixture {
	t.Helper()
	return newInventoryAuthorityFixtureWithSigners(t, nodeID, 20*time.Second)
}

func newInventoryAuthorityFixtureWithSigners(t *testing.T, nodeID string, timeout time.Duration, additional ...domain.NodeRecoverySigner) inventoryAuthorityFixture {
	t.Helper()
	return newInventoryAuthorityFixtureForAuthority(t, "authority", nodeID, timeout, additional...)
}

func newInventoryAuthorityFixtureForAuthority(t *testing.T, authorityName, nodeID string, timeout time.Duration, additional ...domain.NodeRecoverySigner) inventoryAuthorityFixture {
	t.Helper()
	authority, primary := sandboxEtcd(t), sandboxEtcd(t)
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	t.Cleanup(cancel)
	cluster := func(client *clientv3.Client) uint64 {
		t.Helper()
		health, err := client.Get(ctx, "/fixture")
		if err != nil || health.Header.ClusterId == 0 {
			t.Fatalf("get cluster ID: %v", err)
		}
		return health.Header.ClusterId
	}
	key, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const root, headKey = "/switchyard-inventory", "/recovery/head"
	writer := tls.Certificate{Certificate: [][]byte{[]byte("fixture inventory controller certificate")}}
	node := domain.NodeRecoveryScope{TenantID: "tenant", NodeID: nodeID, NamespaceID: "root"}
	scope := domain.InventoryObservationScope{NodeRecoveryScope: node, IngressPointID: "lan"}
	source := domain.InventorySource{Kind: domain.InventoryLinuxNetlink, NativeKey: "native-domain"}
	head := WriterHead{AuthorityID: authorityName, Epoch: "epoch-1", Generation: 1, State: "active", IntentClusterID: cluster(primary),
		IntentRoot: root, IntentServerKeys: []string{strings.Repeat("a", 64)}, WriterCertificates: []string{digestBytes(writer.Certificate[0])},
		RoutedSigners: []domain.NodeRecoverySigner{{Scope: node, PublicKey: base64.RawURLEncoding.EncodeToString(key)}}}
	head.RoutedSigners = append(head.RoutedSigners, additional...)
	slices.SortFunc(head.RoutedSigners, func(a, b domain.NodeRecoverySigner) int {
		return strings.Compare(a.Scope.NodeID, b.Scope.NodeID)
	})
	authorityID := cluster(authority)
	if err := BootstrapWriterHead(ctx, authority, primary, headKey, root, authorityID, head); err != nil {
		t.Fatal(err)
	}
	fence, err := NewWriterFence(ctx, authority, headKey, authorityID, head.AuthorityID, head.Epoch, writer, Timeouts{})
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewFencedCommitStore(ctx, primary, root, fence, Timeouts{})
	if err != nil {
		t.Fatal(err)
	}
	return inventoryAuthorityFixture{ctx, authority, primary, root, headKey, authorityID, head, store, scope, source, private}
}

func (f inventoryAuthorityFixture) observation(t *testing.T, boot, previousBoot string, sequence uint64, at time.Time) domain.SignedInventoryObservation {
	t.Helper()
	snapshot := domain.InventorySnapshot{Complete: true, Visibility: domain.SubjectIndividual,
		Interfaces: []domain.InventoryInterface{{InterfaceID: "stable-local-id", Identity: domain.InventoryInterfaceKnown,
			NativeConfigID: "native-config-id", NativeName: "lan0", NativeDescription: "Operator description",
			AddressFamilies: []string{"ipv4", "ipv6"}, Link: domain.InventoryLinkUp, MTU: 1500}}}
	return f.sign(t, domain.InventoryObservation{SchemaVersion: domain.InventoryObservationVersion, AuthorityID: f.head.AuthorityID,
		AuthorityEpoch: f.head.Epoch, AuthorityGeneration: f.head.Generation, Scope: f.scope, Source: f.source,
		BootID: boot, PreviousBootID: previousBoot, Sequence: sequence, ObservedAt: at.UTC().Format(time.RFC3339Nano),
		SnapshotHash: hashInventorySnapshot(t, snapshot), Snapshot: snapshot})
}

func (f inventoryAuthorityFixture) sign(t *testing.T, observation domain.InventoryObservation) domain.SignedInventoryObservation {
	t.Helper()
	proof, err := domain.SignInventoryObservation(observation, f.signing)
	if err != nil {
		t.Fatal(err)
	}
	return proof
}

func hashInventorySnapshot(t *testing.T, snapshot domain.InventorySnapshot) string {
	t.Helper()
	digest, err := snapshot.Hash()
	if err != nil {
		t.Fatal(err)
	}
	return digest
}

func acceptOneNewInventoryBoot(t *testing.T, fixture inventoryAuthorityFixture, candidates []domain.SignedInventoryObservation) domain.SignedInventoryObservation {
	t.Helper()
	type outcome struct {
		proof domain.SignedInventoryObservation
		err   error
	}
	gate := make(chan struct{})
	outcomes := make(chan outcome, len(candidates))
	for _, candidate := range candidates {
		go func() {
			<-gate
			err := fixture.store.RecordInventoryObservation(fixture.ctx, candidate.Observation.Scope.NodeRecoveryScope, candidate)
			outcomes <- outcome{candidate, err}
		}()
	}
	close(gate)
	var winner domain.SignedInventoryObservation
	for range candidates {
		out := <-outcomes
		if out.err == nil {
			if winner.Signature != "" {
				t.Fatal("both competing boot transitions succeeded")
			}
			winner = out.proof
		} else if !errors.Is(out.err, ErrInventorySequence) {
			t.Fatalf("wrong competing boot error: %v", out.err)
		}
	}
	if winner.Signature == "" {
		t.Fatal("both competing boot transitions failed")
	}
	return winner
}
