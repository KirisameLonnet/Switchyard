//go:build linux && switchyard_isolated_test

package etcd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/compiler"

	"switchyard/internal/domain"
	"switchyard/internal/service/inventory"
	"switchyard/internal/service/work"
)

// egressSwitchStoreFixture opens a fenced store whose head lists the node
// signer, so signatures are checked by the production path: BootstrapWriterHead,
// NewWriterFence and NewFencedCommitStore are the real constructors, and both
// etcd members live in private socket directories.
func egressSwitchStoreFixture(t *testing.T, interceptors ...grpc.UnaryClientInterceptor) (*Store, ed25519.PrivateKey, domain.NodeRecoveryScope) {
	t.Helper()
	authority, primary := sandboxEtcd(t), sandboxEtcd(t, interceptors...)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	t.Cleanup(cancel)
	cluster := func(client *clientv3.Client) uint64 {
		t.Helper()
		health, err := client.Get(ctx, "/fixture")
		if err != nil || health.Header.ClusterId == 0 {
			t.Fatalf("get cluster ID: %v", err)
		}
		return health.Header.ClusterId
	}
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	scope := domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "node", NamespaceID: "root"}
	const root, headKey = "/switchyard-egress", "/recovery/head"
	writer := tls.Certificate{Certificate: [][]byte{[]byte("fixture egress controller certificate")}}
	head := WriterHead{AuthorityID: "authority", Epoch: "epoch-1", Generation: 1, State: "active", IntentClusterID: cluster(primary),
		IntentRoot: root, IntentServerKeys: []string{strings.Repeat("a", 64)}, WriterCertificates: []string{digestBytes(writer.Certificate[0])},
		RoutedSigners: []domain.NodeRecoverySigner{{Scope: scope,
			PublicKey: base64.RawURLEncoding.EncodeToString(public)}}}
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
	// The observation is validated against the published plan. The fixture
	// supplies the plan the node installed instead of publishing a whole
	// routed assignment, which belongs to the routed publication tests.
	store.egressPlan = func(context.Context, domain.NodeRecoveryScope) (string, domain.LinuxRoutedProgram, error) {
		return egressSwitchFixturePlan, egressSwitchFixtureProgram(), nil
	}
	return store, key, scope
}

const egressSwitchFixturePlan = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

// egressSwitchFixtureProgram is the published program the fixture node
// installed: one group with two approved candidates at positions 0 and 1.
func egressSwitchFixtureProgram() domain.LinuxRoutedProgram {
	return domain.LinuxRoutedProgram{NodeID: "node", NamespaceID: "root", NFTVersion: "1.1.7",
		Prerouting: domain.LinuxRouteChain{Table: "swy", Chain: "classify", LeaseID: "classified"},
		Selectors: []domain.LinuxSelectorGroup{{ID: "0123456789abcdef", Family: domain.PathIPv4, Initial: 0,
			Candidates: []domain.LinuxSelectorCandidate{
				{Position: 0, EgressID: "primary", LeaseID: "primary", Interface: "eth0", Gateway: netip.MustParseAddr("198.51.100.1"), Mark: 0x01000000, Mask: 0xff000000, Table: 4001},
				{Position: 1, EgressID: "backup", LeaseID: "backup", Interface: "eth1", Gateway: netip.MustParseAddr("198.51.100.2"), Mark: 0x02000000, Mask: 0xff000000, Table: 4002},
			}}}}
}

func TestEgressSwitchObservationRequiresAdvancingSequence(t *testing.T) {
	store, key, scope := egressSwitchStoreFixture(t)
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	plan := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	observation := func(sequence uint64, from, to int, moment time.Time) domain.SignedEgressSwitchObservation {
		signed, err := domain.SignEgressSwitchObservation(domain.EgressSwitchObservation{
			SchemaVersion: domain.EgressSwitchObservationVersion, TenantID: "tenant", NodeID: "node", NamespaceID: "root",
			PlanHash: plan, GroupID: "0123456789abcdef", Sequence: sequence, ObservedAt: moment.Format(time.RFC3339Nano),
			FromPosition: domain.SelectorPosition(from), ToPosition: domain.SelectorPosition(to),
			FromEgressID: []string{"primary", "backup"}[from], ToEgressID: []string{"primary", "backup"}[to],
			Reason: "candidate-down", Mode: domain.EgressSwitchAuto,
			Evidence: domain.EgressSwitchEvidence{FromPhase: domain.EgressHealthDown, FromObservedAt: moment,
				ToPhase: domain.EgressHealthHealthy, ToObservedAt: moment, FromFailure: domain.EgressProbeTimedOut}}, key)
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}
	first := observation(2, 0, 1, at)
	if err := store.RecordEgressSwitchObservation(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	// An exact replay is acknowledged. An older sequence is already
	// superseded, which is a successful no-op: a lost or reordered delivery
	// must never dead-letter. A different record at the same sequence is
	// refused.
	if err := store.RecordEgressSwitchObservation(t.Context(), first); err != nil {
		t.Fatalf("an exact replay was refused: %v", err)
	}
	if err := store.RecordEgressSwitchObservation(t.Context(), observation(1, 0, 1, at.Add(time.Second))); !errors.Is(err, ErrEgressSwitchExpired) {
		t.Fatalf("an older sequence was not reported as expired: %v", err)
	}
	if err := store.RecordEgressSwitchObservation(t.Context(), observation(2, 1, 0, at.Add(time.Second))); !errors.Is(err, domain.ErrEgressSwitch) {
		t.Fatalf("a conflicting record at the same sequence was accepted: %v", err)
	}
	// A record that jumps past its predecessor is the group's absolute
	// state; a dropped record must not poison every later observation.
	next := observation(4, 1, 0, at.Add(time.Second))
	if err := store.RecordEgressSwitchObservation(t.Context(), next); err != nil {
		t.Fatalf("the continuing switch was refused: %v", err)
	}
	record, alerts, err := store.EgressSwitchRecords(t.Context(), scope, plan, "0123456789abcdef")
	if err != nil || record.Observation.Sequence != 4 || len(alerts) != 0 {
		t.Fatalf("stored record: %+v %+v %v", record, alerts, err)
	}
}

func TestEgressSwitchConflictIsDriftNotAnAuthorizedSwitch(t *testing.T) {
	store, key, scope := egressSwitchStoreFixture(t)
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	plan := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	conflict, err := domain.SignEgressSwitchConflict(domain.EgressSwitchConflict{
		SchemaVersion: domain.EgressSwitchConflictVersion, TenantID: "tenant", NodeID: "node", NamespaceID: "root",
		PlanHash: plan, GroupID: "0123456789abcdef", ObservedAt: at.Format(time.RFC3339Nano),
		ExpectedPosition: 1, ObservedPosition: 0, NativeDigest: hex64()}, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RecordEgressSwitchConflict(t.Context(), conflict); err != nil {
		t.Fatal(err)
	}
	// Recording drift never creates an authorized observation for the group.
	observation, alerts, err := store.EgressSwitchRecords(t.Context(), scope, plan, "0123456789abcdef")
	if err != nil || observation.Observation.Sequence != 0 || len(alerts) != 0 {
		t.Fatalf("drift was recorded as an authorized switch: %+v %+v %v", observation, alerts, err)
	}
	conflicts, err := store.EgressSwitchConflicts(t.Context(), scope, plan, "0123456789abcdef")
	if err != nil || len(conflicts) != 1 || conflicts[0].Conflict.ExpectedPosition != 1 {
		t.Fatalf("drift was not retained: %+v %v", conflicts, err)
	}
}

func hex64() string {
	return "b185e71ff67f3f35661fea57967bca11225b3e6268288fccae0cf5d23aecf8c8"
}

// TestEgressSwitchObservationNeverWritesIntent proves the control plane treats
// an authorized local switch as evidence: it lands only under the node's
// egress-switch subtree, and no intent key is created or changed.
func TestEgressSwitchObservationNeverWritesIntent(t *testing.T) {
	store, key, scope := egressSwitchStoreFixture(t)
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	plan := strings.Repeat("a", 64)
	// The writer head and its root already exist; capture every key before the
	// node reports anything.
	before, err := store.client.Get(t.Context(), store.root, clientv3.WithPrefix(), clientv3.WithKeysOnly())
	if err != nil {
		t.Fatal(err)
	}
	signed, err := domain.SignEgressSwitchObservation(domain.EgressSwitchObservation{
		SchemaVersion: domain.EgressSwitchObservationVersion, TenantID: "tenant", NodeID: "node", NamespaceID: "root",
		PlanHash: plan, GroupID: "0123456789abcdef", Sequence: 2, ObservedAt: at.Format(time.RFC3339Nano),
		FromPosition: 0, ToPosition: 1, FromEgressID: "primary", ToEgressID: "backup",
		Reason: "candidate-down", Mode: domain.EgressSwitchAuto,
		Evidence: domain.EgressSwitchEvidence{FromPhase: domain.EgressHealthDown, FromObservedAt: at,
			ToPhase: domain.EgressHealthHealthy, ToObservedAt: at, FromFailure: domain.EgressProbeTimedOut}}, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RecordEgressSwitchObservation(t.Context(), signed); err != nil {
		t.Fatal(err)
	}
	after, err := store.client.Get(t.Context(), store.root, clientv3.WithPrefix(), clientv3.WithKeysOnly())
	if err != nil {
		t.Fatal(err)
	}
	prefix := egressSwitchObservationKey(store.root, scope, plan, "0123456789abcdef")
	for _, row := range after.Kvs {
		if strings.HasPrefix(string(row.Key), prefix) {
			continue
		}
		if previous, ok := findKey(before.Kvs, string(row.Key)); !ok || !bytes.Equal(previous.Value, row.Value) {
			t.Fatalf("reporting a switch wrote outside the evidence subtree: %s", row.Key)
		}
	}
	if len(after.Kvs) != len(before.Kvs)+2 {
		t.Fatalf("reporting a switch changed %d keys, want the latest record plus one history entry", len(after.Kvs)-len(before.Kvs))
	}
}

func findKey(rows []*mvccpb.KeyValue, key string) (*mvccpb.KeyValue, bool) {
	for _, row := range rows {
		if string(row.Key) == key {
			return row, true
		}
	}
	return nil, false
}

// One sustained drift must be one record, not a new key every round: the key
// names the drift (plan, group, native element) and re-observing it updates the
// latest observation time.
func TestEgressSwitchConflictKeyIsStableAcrossObservations(t *testing.T) {
	store, key, scope := egressSwitchStoreFixture(t)
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	plan := strings.Repeat("a", 64)
	conflict := func(moment time.Time) domain.SignedEgressSwitchConflict {
		signed, err := domain.SignEgressSwitchConflict(domain.EgressSwitchConflict{
			SchemaVersion: domain.EgressSwitchConflictVersion, TenantID: "tenant", NodeID: "node", NamespaceID: "root",
			PlanHash: plan, GroupID: "0123456789abcdef", ObservedAt: moment.Format(time.RFC3339Nano),
			ExpectedPosition: 1, ObservedPosition: 0, NativeDigest: hex64()}, key)
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}
	if err := store.RecordEgressSwitchConflict(t.Context(), conflict(at)); err != nil {
		t.Fatal(err)
	}
	// The same drift observed again is one record with a newer time.
	if err := store.RecordEgressSwitchConflict(t.Context(), conflict(at.Add(time.Minute))); err != nil {
		t.Fatalf("re-observing the same drift was refused: %v", err)
	}
	conflicts, err := store.EgressSwitchConflicts(t.Context(), scope, plan, "0123456789abcdef")
	if err != nil || len(conflicts) != 1 {
		t.Fatalf("the sustained drift created %d records: %v", len(conflicts), err)
	}
	if !conflicts[0].Conflict.Time().Equal(at.Add(time.Minute)) {
		t.Fatalf("the record kept the older observation: %s", conflicts[0].Conflict.ObservedAt)
	}
	// An older observation of the same drift is refused rather than rewinding.
	if err := store.RecordEgressSwitchConflict(t.Context(), conflict(at)); !errors.Is(err, domain.ErrEgressSwitch) {
		t.Fatalf("an older observation was accepted: %v", err)
	}
}

// The control plane must reject a switch that does not describe a candidate of
// the published plan, and must show an accepted switch as authorized rather
// than as drift.
func TestEgressSwitchViewSeparatesAuthorizedSwitchFromDrift(t *testing.T) {
	store, key, scope := egressSwitchStoreFixture(t)
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	observation := func(to domain.SelectorPosition, egress string, sequence uint64) domain.SignedEgressSwitchObservation {
		return domain.SignedEgressSwitchObservation{Observation: domain.EgressSwitchObservation{
			SchemaVersion: domain.EgressSwitchObservationVersion, TenantID: "tenant", NodeID: "node", NamespaceID: "root",
			PlanHash: egressSwitchFixturePlan, GroupID: "0123456789abcdef", Sequence: sequence,
			ObservedAt:   at.Add(time.Duration(sequence) * time.Second).Format(time.RFC3339Nano),
			FromPosition: 0, ToPosition: to, FromEgressID: "primary", ToEgressID: egress,
			Reason: "candidate-down", Mode: domain.EgressSwitchAuto,
			Evidence: domain.EgressSwitchEvidence{FromPhase: domain.EgressHealthDown, FromObservedAt: at,
				ToPhase: domain.EgressHealthHealthy, ToObservedAt: at, FromFailure: domain.EgressProbeTimedOut}},
			Signature: ""}
	}
	signObservation := func(to domain.SelectorPosition, egress string, sequence uint64) domain.SignedEgressSwitchObservation {
		signed, err := domain.SignEgressSwitchObservation(observation(to, egress, sequence).Observation, key)
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}
	// A position outside the approved candidates, or an egress that does not
	// belong to the position, is refused: the console must never show it as an
	// authorized switch.
	for name, invalid := range map[string]domain.SignedEgressSwitchObservation{
		"position outside the plan":    signObservation(7, "backup", 2),
		"egress at the wrong position": signObservation(1, "proxy", 2),
	} {
		if err := store.RecordEgressSwitchObservation(t.Context(), invalid); !errors.Is(err, domain.ErrEgressSwitch) {
			t.Fatalf("%s was accepted: %v", name, err)
		}
	}
	// The published candidate is an authorized local switch, not drift.
	if err := store.RecordEgressSwitchObservation(t.Context(), signObservation(1, "backup", 2)); err != nil {
		t.Fatal(err)
	}
	status, err := store.EgressSwitchGroupStatus(t.Context(), scope, egressSwitchFixturePlan, "0123456789abcdef")
	if err != nil || !status.Authorized || status.Observation.Observation.ToPosition != 1 ||
		status.Observation.Observation.ToEgressID != "backup" || len(status.Conflicts) != 0 {
		t.Fatalf("the authorized switch was not shown as authorized: %+v %v", status, err)
	}
	// A foreign element is drift, and it never becomes an authorized switch.
	conflict, err := domain.SignEgressSwitchConflict(domain.EgressSwitchConflict{
		SchemaVersion: domain.EgressSwitchConflictVersion, TenantID: "tenant", NodeID: "node", NamespaceID: "root",
		PlanHash: egressSwitchFixturePlan, GroupID: "0123456789abcdef", ObservedAt: at.Format(time.RFC3339Nano),
		ExpectedPosition: 1, ObservedPosition: 0, NativeDigest: hex64()}, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RecordEgressSwitchConflict(t.Context(), conflict); err != nil {
		t.Fatal(err)
	}
	status, err = store.EgressSwitchGroupStatus(t.Context(), scope, egressSwitchFixturePlan, "0123456789abcdef")
	if err != nil || !status.Authorized || len(status.Conflicts) != 1 {
		t.Fatalf("drift hid the authorized switch: %+v %v", status, err)
	}
}

// A blocked group is its own absolute state: it names no candidate, so the
// control plane must accept it instead of validating a source egress the node
// cannot provide. Lifting the block back onto a candidate must also be accepted
// even though the previous record carried no position.
func TestEgressSwitchBlockedObservationIsAccepted(t *testing.T) {
	store, key, scope := egressSwitchStoreFixture(t)
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	blocked, err := domain.SignEgressSwitchObservation(domain.EgressSwitchObservation{
		SchemaVersion: domain.EgressSwitchObservationVersion, TenantID: "tenant", NodeID: "node", NamespaceID: "root",
		PlanHash: egressSwitchFixturePlan, GroupID: "0123456789abcdef", Sequence: 2,
		ObservedAt: at.Format(time.RFC3339Nano), Blocked: true, Reason: "all-candidates-faulted",
		Mode: domain.EgressSwitchAuto,
		Evidence: domain.EgressSwitchEvidence{FromPhase: domain.EgressHealthHealthy, FromObservedAt: at,
			ToPhase: domain.EgressHealthDown, ToObservedAt: at}}, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RecordEgressSwitchObservation(t.Context(), blocked); err != nil {
		t.Fatalf("a blocked observation was refused: %v", err)
	}
	lifted, err := domain.SignEgressSwitchObservation(domain.EgressSwitchObservation{
		SchemaVersion: domain.EgressSwitchObservationVersion, TenantID: "tenant", NodeID: "node", NamespaceID: "root",
		PlanHash: egressSwitchFixturePlan, GroupID: "0123456789abcdef", Sequence: 3,
		ObservedAt: at.Add(time.Second).Format(time.RFC3339Nano), FromBlocked: true,
		ToPosition: 1, ToEgressID: "backup", Reason: "candidate-recovered", Mode: domain.EgressSwitchAuto,
		Evidence: domain.EgressSwitchEvidence{FromPhase: domain.EgressHealthDown, FromObservedAt: at,
			ToPhase: domain.EgressHealthHealthy, ToObservedAt: at}}, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RecordEgressSwitchObservation(t.Context(), lifted); err != nil {
		t.Fatalf("lifting the block was refused: %v", err)
	}
	record, _, err := store.EgressSwitchRecords(t.Context(), scope, egressSwitchFixturePlan, "0123456789abcdef")
	if err != nil || record.Observation.Blocked || record.Observation.ToPosition != 1 {
		t.Fatalf("the lifted state was not stored: %+v %v", record, err)
	}
}

// A record naming a plan the node no longer runs is refused unless that plan
// is still inside the accepted window; a switch decided just before a new
// publication must not dead-letter.
func TestEgressSwitchObservationOfAReplacedPlanIsAccepted(t *testing.T) {
	store, key, _ := egressSwitchStoreFixture(t)
	const previousPlan = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	if err := store.RecordEgressSwitchObservation(t.Context(), inFlightObservation(t, key, previousPlan)); !errors.Is(err, domain.ErrEgressSwitch) {
		t.Fatalf("a plan outside the window was accepted: %v", err)
	}
	store.egressPlans = func(context.Context, domain.NodeRecoveryScope) (map[string]domain.LinuxRoutedProgram, error) {
		return map[string]domain.LinuxRoutedProgram{
			egressSwitchFixturePlan: egressSwitchFixtureProgram(),
			previousPlan:            egressSwitchFixtureProgram()}, nil
	}
	if err := store.RecordEgressSwitchObservation(t.Context(), inFlightObservation(t, key, previousPlan)); err != nil {
		t.Fatalf("an in-flight record of a replaced plan was refused: %v", err)
	}
}

func inFlightObservation(t *testing.T, key ed25519.PrivateKey, plan string) domain.SignedEgressSwitchObservation {
	t.Helper()
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	signed, err := domain.SignEgressSwitchObservation(domain.EgressSwitchObservation{
		SchemaVersion: domain.EgressSwitchObservationVersion, TenantID: "tenant", NodeID: "node", NamespaceID: "root",
		PlanHash: plan, GroupID: "0123456789abcdef", Sequence: 2,
		ObservedAt: at.Format(time.RFC3339Nano), FromPosition: 0, ToPosition: 1,
		FromEgressID: "primary", ToEgressID: "backup", Reason: "candidate-down", Mode: domain.EgressSwitchAuto,
		Evidence: domain.EgressSwitchEvidence{FromPhase: domain.EgressHealthDown, FromObservedAt: at,
			ToPhase: domain.EgressHealthHealthy, ToObservedAt: at}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

// A forged position or egress is the node's fault and is refused.
func TestEgressSwitchForgedPositionOrEgressIsRefused(t *testing.T) {
	store, key, _ := egressSwitchStoreFixture(t)
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	for name, forged := range map[string]struct {
		position domain.SelectorPosition
		egress   string
	}{
		"position outside the candidates": {7, "backup"},
		"egress at another position":      {1, "proxy"},
	} {
		signed, err := domain.SignEgressSwitchObservation(domain.EgressSwitchObservation{
			SchemaVersion: domain.EgressSwitchObservationVersion, TenantID: "tenant", NodeID: "node", NamespaceID: "root",
			PlanHash: egressSwitchFixturePlan, GroupID: "0123456789abcdef", Sequence: 2,
			ObservedAt: at.Format(time.RFC3339Nano), FromPosition: 0, ToPosition: forged.position,
			FromEgressID: "primary", ToEgressID: forged.egress, Reason: "candidate-down", Mode: domain.EgressSwitchAuto,
			Evidence: domain.EgressSwitchEvidence{FromPhase: domain.EgressHealthDown, FromObservedAt: at,
				ToPhase: domain.EgressHealthHealthy, ToObservedAt: at}}, key)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.RecordEgressSwitchObservation(t.Context(), signed); !errors.Is(err, domain.ErrEgressSwitch) {
			t.Fatalf("%s was accepted: %v", name, err)
		}
	}
}

// Resolution depends on the latest authorized position, even when its clock
// timestamp predates the conflicting native reading.
func TestEgressSwitchConflictResolvesWhenAuthorizedPositionMatches(t *testing.T) {
	store, key, scope := egressSwitchStoreFixture(t)
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	signObservation := func(sequence uint64, at time.Time, position domain.SelectorPosition, egress string) domain.SignedEgressSwitchObservation {
		from, fromEgress := 1, "backup"
		if position == 1 {
			from, fromEgress = 0, "primary"
		}
		signed, err := domain.SignEgressSwitchObservation(domain.EgressSwitchObservation{
			SchemaVersion: domain.EgressSwitchObservationVersion, TenantID: "tenant", NodeID: "node", NamespaceID: "root",
			PlanHash: egressSwitchFixturePlan, GroupID: "0123456789abcdef", Sequence: sequence,
			ObservedAt:   at.Format(time.RFC3339Nano),
			FromPosition: domain.SelectorPosition(from), ToPosition: position, FromEgressID: fromEgress, ToEgressID: egress,
			Reason: "candidate-down", Mode: domain.EgressSwitchAuto,
			Evidence: domain.EgressSwitchEvidence{FromPhase: domain.EgressHealthDown, FromObservedAt: at,
				ToPhase: domain.EgressHealthHealthy, ToObservedAt: at}}, key)
		if err != nil {
			t.Fatalf("sign observation: %v", err)
		}
		return signed
	}
	// The node first chose the backup candidate and reported it.
	if err := store.RecordEgressSwitchObservation(t.Context(), signObservation(2, at.Add(2*time.Second), 1, "backup")); err != nil {
		t.Fatal(err)
	}
	// A foreign element at position 0 is drift against that choice.
	drift := func(moment time.Time) domain.SignedEgressSwitchConflict {
		signed, err := domain.SignEgressSwitchConflict(domain.EgressSwitchConflict{
			SchemaVersion: domain.EgressSwitchConflictVersion, TenantID: "tenant", NodeID: "node", NamespaceID: "root",
			PlanHash: egressSwitchFixturePlan, GroupID: "0123456789abcdef", ObservedAt: moment.Format(time.RFC3339Nano),
			ExpectedPosition: 1, ObservedPosition: 0, NativeDigest: hex64()}, key)
		if err != nil {
			t.Fatalf("sign conflict: %v", err)
		}
		return signed
	}
	if err := store.RecordEgressSwitchConflict(t.Context(), drift(at.Add(3*time.Second))); err != nil {
		t.Fatal(err)
	}
	status, err := store.EgressSwitchGroupStatus(t.Context(), scope, egressSwitchFixturePlan, "0123456789abcdef")
	if err != nil || len(status.UnresolvedDrift) != 1 {
		t.Fatalf("a live drift was not left unresolved: %+v %v", status, err)
	}
	// The latest authorized sequence agrees with the native position even
	// though its timestamp is before the conflicting reading.
	if err := store.RecordEgressSwitchObservation(t.Context(), signObservation(3, at.Add(2500*time.Millisecond), 0, "primary")); err != nil {
		t.Fatal(err)
	}
	status, err = store.EgressSwitchGroupStatus(t.Context(), scope, egressSwitchFixturePlan, "0123456789abcdef")
	if err != nil || len(status.Conflicts) != 1 || len(status.UnresolvedDrift) != 0 {
		t.Fatalf("later agreeing evidence did not resolve the drift: %+v %v", status, err)
	}
}

type egressSwitchNodeAuthenticator struct{}

func (egressSwitchNodeAuthenticator) Authenticate(context.Context) (inventory.Principal, error) {
	return inventory.Principal{ID: "mtls:v1:" + hex64()}, nil
}

func newEgressSwitchReceiptService(t *testing.T, store *Store, scope domain.NodeRecoveryScope) *work.RoutedReceiptService {
	t.Helper()
	service, err := work.NewRoutedReceiptService(egressSwitchNodeAuthenticator{}, store,
		[]work.RoutedReceiptPrincipal{{Scope: scope, CertificateSHA256: hex64()}})
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func TestEgressSwitchEtcdReadWriteAndCASFailuresAreUnavailable(t *testing.T) {
	for _, name := range []string{"read failure", "write failure", "concurrent write"} {
		t.Run(name, func(t *testing.T) {
			var enabled bool
			var transactions int
			var conflict func(context.Context) error
			intercept := func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn,
				invoke grpc.UnaryInvoker, opts ...grpc.CallOption,
			) error {
				if enabled && method == "/etcdserverpb.KV/Txn" {
					transactions++
					switch {
					case name == "read failure" && transactions == 1,
						name == "write failure" && transactions == 2:
						return status.Error(codes.Internal, "injected etcd transport failure")
					case name == "concurrent write" && transactions == 2:
						if err := conflict(ctx); err != nil {
							return err
						}
					}
				}
				return invoke(ctx, method, req, reply, cc, opts...)
			}
			store, signer, scope := egressSwitchStoreFixture(t, intercept)
			service := newEgressSwitchReceiptService(t, store, scope)
			observation := inFlightObservation(t, signer, egressSwitchFixturePlan)
			competitor := observation.Observation
			competitor.Sequence++
			competing, err := domain.SignEgressSwitchObservation(competitor, signer)
			if err != nil {
				t.Fatal(err)
			}
			competingRaw, err := json.Marshal(competing)
			if err != nil {
				t.Fatal(err)
			}
			key := egressSwitchObservationKey(store.root, scope, observation.Observation.PlanHash, observation.Observation.GroupID)
			conflict = func(ctx context.Context) error {
				_, err := store.client.Put(ctx, key, string(competingRaw))
				return err
			}
			raw, err := json.Marshal(observation)
			if err != nil {
				t.Fatal(err)
			}
			enabled = true
			_, err = service.RecordEgressSwitch(t.Context(), &v1.RecordEgressSwitchRequest{SignedObservation: raw})
			enabled = false
			if status.Code(err) != codes.Unavailable {
				t.Fatalf("got %v after %d transactions, want Unavailable", err, transactions)
			}
			rows, err := store.client.Get(t.Context(), key)
			if err != nil {
				t.Fatal(err)
			}
			if name == "concurrent write" {
				if transactions != 2 || len(rows.Kvs) != 1 || !bytes.Equal(rows.Kvs[0].Value, competingRaw) {
					t.Fatal("the losing write replaced the competing observation")
				}
			} else if len(rows.Kvs) != 0 {
				t.Fatal("the failed write unexpectedly persisted an observation")
			}
		})
	}
}

func egressAlertAt(t *testing.T, key ed25519.PrivateKey, scope domain.NodeRecoveryScope, group string,
	seq uint64, position domain.SelectorPosition,
) domain.SignedEgressSwitchAlert {
	t.Helper()
	now := time.Now().UTC()
	alert, err := domain.SignEgressSwitchAlert(domain.EgressSwitchAlert{
		SchemaVersion: domain.EgressSwitchAlertVersion, TenantID: scope.TenantID, NodeID: scope.NodeID,
		NamespaceID: scope.NamespaceID, PlanHash: egressSwitchFixturePlan, GroupID: group,
		Sequence: seq, Position: position, EgressID: "backup", ObservedAt: now.Format(time.RFC3339Nano),
		Kind: domain.EgressSwitchFixedFault, Reason: "candidate-down",
		Evidence: domain.EgressSwitchEvidence{FromPhase: domain.EgressHealthDown, FromObservedAt: now,
			ToPhase: domain.EgressHealthHealthy, ToObservedAt: now},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	return alert
}

func TestEgressSwitchAlertPositionOutsideGroupIsInvalidArgument(t *testing.T) {
	store, key, scope := egressSwitchStoreFixture(t)
	service := newEgressSwitchReceiptService(t, store, scope)
	alert := egressAlertAt(t, key, scope, "0123456789abcdef", 1, 999)
	raw, err := json.Marshal(alert)
	if err != nil {
		t.Fatal(err)
	}
	_, err = service.RecordEgressSwitchAlert(t.Context(), &v1.RecordEgressSwitchAlertRequest{SignedAlert: raw})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("got %v, want InvalidArgument", err)
	}
}

func TestEgressSwitchAlertsRetainLatest256PerGroup(t *testing.T) {
	store, key, scope := egressSwitchStoreFixture(t)
	const group, otherGroup = "0123456789abcdef", "fedcba9876543210"
	program := egressSwitchFixtureProgram()
	other := program.Selectors[0]
	other.ID = otherGroup
	program.Selectors = append(program.Selectors, other)
	store.egressPlan = func(context.Context, domain.NodeRecoveryScope) (string, domain.LinuxRoutedProgram, error) {
		return egressSwitchFixturePlan, program, nil
	}
	add := func(group string, sequence uint64) {
		t.Helper()
		if err := store.RecordEgressSwitchAlert(t.Context(), egressAlertAt(t, key, scope, group, sequence, 1)); err != nil {
			t.Fatalf("record alert %d: %v", sequence, err)
		}
	}
	add(otherGroup, 1)
	add(group, 3)
	for seq := uint64(5); seq <= 260; seq++ {
		add(group, seq)
	}
	add(group, 4) // A late arrival below the retained window stays pruned.
	add(group, 261)
	rows, err := store.client.Get(t.Context(), egressSwitchAlertKey(store.root, scope, egressSwitchFixturePlan, group)+"/", clientv3.WithPrefix())
	if err != nil || len(rows.Kvs) != 256 {
		t.Fatalf("stored alerts are not bounded to 256: %v", err)
	}
	for pos, row := range rows.Kvs {
		want := egressSwitchAlertSequenceKey(store.root, scope, egressSwitchFixturePlan, group, uint64(pos+6))
		if string(row.Key) != want {
			t.Fatalf("stored alerts missed a later sequence at index %d", pos)
		}
	}
	otherKey := egressSwitchAlertSequenceKey(store.root, scope, egressSwitchFixturePlan, otherGroup, 1)
	otherRows, err := store.client.Get(t.Context(), otherKey)
	if err != nil || len(otherRows.Kvs) != 1 {
		t.Fatalf("pruning affected another group: %v", err)
	}
}

func TestEgressSwitchConflictRequiresPublishedPlanAndGroup(t *testing.T) {
	store, key, scope := egressSwitchStoreFixture(t)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for _, tc := range []struct{ plan, group string }{
		{strings.Repeat("b", 64), "0123456789abcdef"},
		{egressSwitchFixturePlan, "fedcba9876543210"},
	} {
		signed, err := domain.SignEgressSwitchConflict(domain.EgressSwitchConflict{
			SchemaVersion: domain.EgressSwitchConflictVersion, TenantID: scope.TenantID, NodeID: scope.NodeID,
			NamespaceID: scope.NamespaceID, PlanHash: tc.plan, GroupID: tc.group, ObservedAt: now,
			ExpectedPosition: 0, ObservedPosition: 1, NativeDigest: hex64(),
		}, key)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.RecordEgressSwitchConflict(t.Context(), signed); err != domain.ErrEgressSwitch {
			t.Fatalf("accepted conflict for an unknown plan or group: %v", err)
		}
	}
}

func TestEgressSwitchPublicationWindowIsPerNodeAndNewestFive(t *testing.T) {
	store, signer, scope := egressSwitchStoreFixture(t)
	store.egressPlan = nil
	ctx := t.Context()
	_, authorityKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := NewEgressSwitchDirectiveIssuer(store, authorityKey)
	if err != nil {
		t.Fatal(err)
	}
	issuer.WithAuthorization(func(context.Context, string, string) error { return nil })
	const group = "0123456789abcdef"
	var nodePlans []string
	var current *routedRecord
	for n := 1; n <= 6; n++ {
		permit := egressWindowFixturePermit(scope, fmt.Sprintf("ours-%d", 7-n), n)
		permit.ScopedOperation = n%2 == 0
		nodePlans = append(nodePlans, permit.PlanHash)
		record := egressWindowFixtureRecord(permit)
		key, op := routedAssignmentKeys(store.root, permit)
		indexKey := egressSwitchPlanIndexKey(key)
		read, err := store.client.Get(ctx, indexKey)
		if err != nil {
			t.Fatal(err)
		}
		var index *mvccpb.KeyValue
		if len(read.Kvs) != 0 {
			index = read.Kvs[0]
		}
		indexWrites, err := routedEgressPlanIndexWrites(store.root, key, index, current, permit)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		ops := append(indexWrites, clientv3.OpPut(key, string(raw)), clientv3.OpPut(op, string(raw)))
		_, err = store.client.Txn(ctx).Then(ops...).Commit()
		if err != nil {
			t.Fatal(err)
		}
		current = &record
		signed, err := issuer.Issue(ctx, EgressSwitchDirectiveRequest{
			TenantID: scope.TenantID, NodeID: scope.NodeID, NamespaceID: scope.NamespaceID, ActorID: "operator",
			OperationID: permit.OperationID, PlanHash: permit.PlanHash, GroupID: group,
			Directive: domain.DefaultEgressSwitchDirective(), Clear: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := issuer.RecordEgressSwitchDirective(ctx, scope, signed, signedDirectiveReceipt(t, signed.Directive, signer)); err != nil {
			t.Fatal(err)
		}
	}
	receipts, err := store.client.Get(ctx, egressSwitchDirectivePrefix(store.root, scope)+"receipt/", clientv3.WithPrefix())
	if err != nil || len(receipts.Kvs) != 5 {
		t.Fatalf("receipt keys did not follow the publication window: %v", err)
	}
	if _, found := findKey(receipts.Kvs, egressSwitchDirectiveReceiptKey(store.root, scope, nodePlans[0], group)); found {
		t.Fatal("receipt for the fifth old plan was retained")
	}
	// Other nodes' operation keys dominate a tenant-level sorted range.
	// There is also no dependence on lexicographic order of our operation IDs.
	for n := 0; n < 30; n++ {
		foreign := scope
		foreign.NodeID = fmt.Sprintf("foreign-%02d", n)
		permit := egressWindowFixturePermit(foreign, fmt.Sprintf("zzz-%02d", n), n+20)
		_, key := routedAssignmentKeys(store.root, permit)
		raw, err := json.Marshal(egressWindowFixtureRecord(permit))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.client.Put(ctx, key, string(raw)); err != nil {
			t.Fatal(err)
		}
	}
	for _, plan := range nodePlans[1:] {
		if err := store.RecordEgressSwitchObservation(ctx, inFlightObservation(t, signer, plan)); err != nil {
			t.Fatalf("current/recent plan %s was refused: %v", plan, err)
		}
	}
	if err := store.RecordEgressSwitchObservation(ctx, inFlightObservation(t, signer, nodePlans[0])); err != domain.ErrEgressSwitch {
		t.Fatalf("accepted the fifth old plan: %v", err)
	}
}

func egressWindowFixturePermit(scope domain.NodeRecoveryScope, operation string, n int) domain.RoutedPlanPermit {
	return domain.RoutedPlanPermit{
		TenantID: scope.TenantID, NodeID: scope.NodeID, NamespaceID: scope.NamespaceID,
		PlanHash: fmt.Sprintf("%064x", n), ArtifactDigest: hex64(), InputGeneration: 1,
		NodeFence: uint64(n), AuthorityGeneration: 1, AuthorityEpoch: "epoch-1", OperationID: operation,
		ReleaseResourceID: "policy", ReleaseWorkID: "work-" + hex64(), TargetRevision: uint64(n),
		ExpiresAt: time.Now().UTC().Add(time.Minute).Format(time.RFC3339),
		Leases:    domain.RoutedPlanLeases{Prerouting: "classified", Forwarding: "forward"},
	}
}

func egressWindowFixtureRecord(permit domain.RoutedPlanPermit) routedRecord {
	record := routedRecord{RoutedAssignment: RoutedAssignment{Permit: permit, Artifact: compiler.LinuxHostNodeArtifact{}},
		ReleaseRevision: 1, InputFence: "1:" + hex64()}
	record.Artifact.Plan.Program = egressSwitchFixtureProgram()
	return record
}

func TestEgressSwitchHistoryRetainsLatest64NewestFirst(t *testing.T) {
	store, key, scope := egressSwitchStoreFixture(t)
	const group = "0123456789abcdef"
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	observation := func(sequence uint64) domain.SignedEgressSwitchObservation {
		from, to := int(sequence%2), int((sequence+1)%2)
		moment := at.Add(time.Duration(sequence) * time.Second)
		signed, err := domain.SignEgressSwitchObservation(domain.EgressSwitchObservation{
			SchemaVersion: domain.EgressSwitchObservationVersion, TenantID: "tenant", NodeID: "node", NamespaceID: "root",
			PlanHash: egressSwitchFixturePlan, GroupID: group, Sequence: sequence, ObservedAt: moment.Format(time.RFC3339Nano),
			FromPosition: domain.SelectorPosition(from), ToPosition: domain.SelectorPosition(to),
			FromEgressID: []string{"primary", "backup"}[from], ToEgressID: []string{"primary", "backup"}[to],
			Reason: "candidate-down", Mode: domain.EgressSwitchAuto,
			Evidence: domain.EgressSwitchEvidence{FromPhase: domain.EgressHealthDown, FromObservedAt: moment,
				ToPhase: domain.EgressHealthHealthy, ToObservedAt: moment, FromFailure: domain.EgressProbeTimedOut}}, key)
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}
	for seq := uint64(1); seq <= 70; seq++ {
		if err := store.RecordEgressSwitchObservation(t.Context(), observation(seq)); err != nil {
			t.Fatalf("record %d: %v", seq, err)
		}
	}
	// A replay and a stale sequence must add nothing.
	if err := store.RecordEgressSwitchObservation(t.Context(), observation(70)); err != nil {
		t.Fatalf("replay: %v", err)
	}
	if err := store.RecordEgressSwitchObservation(t.Context(), observation(3)); !errors.Is(err, ErrEgressSwitchExpired) {
		t.Fatalf("stale sequence: %v", err)
	}
	history, err := store.EgressSwitchHistory(t.Context(), scope, egressSwitchFixturePlan, group)
	if err != nil || len(history) != 64 {
		t.Fatalf("history length %d: %v", len(history), err)
	}
	for i, record := range history {
		if want := uint64(70 - i); record.Sequence != want {
			t.Fatalf("history[%d] is sequence %d, want %d", i, record.Sequence, want)
		}
	}
	rows, err := store.client.Get(t.Context(), egressSwitchObservationKey(store.root, scope, egressSwitchFixturePlan, group)+"/history/", clientv3.WithPrefix())
	if err != nil || len(rows.Kvs) != 64 {
		t.Fatalf("stored history is not bounded to 64: %v", err)
	}
}
