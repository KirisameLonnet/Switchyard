//go:build linux && switchyard_isolated_test

package etcd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
)

// egressSwitchStoreFixture opens a fenced store whose head lists the node
// signer, so signatures are checked by the production path: BootstrapWriterHead,
// NewWriterFence and NewFencedCommitStore are the real constructors, and both
// etcd members live in private socket directories.
func egressSwitchStoreFixture(t *testing.T) (*Store, ed25519.PrivateKey, domain.NodeRecoveryScope) {
	t.Helper()
	authority, primary := sandboxEtcd(t), sandboxEtcd(t)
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
	if len(after.Kvs) != len(before.Kvs)+1 {
		t.Fatalf("reporting a switch changed %d keys, want exactly one new evidence key", len(after.Kvs)-len(before.Kvs))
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

// A conflict whose native position later matches the authorized observation is
// resolved: it is no longer listed as unresolved drift. A conflict that still
// disagrees stays unresolved, and one that is older than the latest authorized
// switch also stays: the newer switch is not evidence about the older drift.
func TestEgressSwitchConflictResolvesWhenLaterEvidenceAgrees(t *testing.T) {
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
	// The node later reports the same native position the drift observed: the
	// conflict is resolved rather than accumulating forever.
	if err := store.RecordEgressSwitchConflict(t.Context(), func() domain.SignedEgressSwitchConflict {
		signed, err := domain.SignEgressSwitchConflict(domain.EgressSwitchConflict{
			SchemaVersion: domain.EgressSwitchConflictVersion, TenantID: "tenant", NodeID: "node", NamespaceID: "root",
			PlanHash: egressSwitchFixturePlan, GroupID: "0123456789abcdef", ObservedAt: at.Add(4 * time.Second).Format(time.RFC3339Nano),
			ExpectedPosition: 1, ObservedPosition: 0, NativeDigest: hex64()}, key)
		if err != nil {
			t.Fatalf("sign conflict: %v", err)
		}
		return signed
	}()); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordEgressSwitchObservation(t.Context(), signObservation(3, at.Add(5*time.Second), 0, "primary")); err != nil {
		t.Fatal(err)
	}
	status, err = store.EgressSwitchGroupStatus(t.Context(), scope, egressSwitchFixturePlan, "0123456789abcdef")
	if err != nil || len(status.Conflicts) != 1 || len(status.UnresolvedDrift) != 0 {
		t.Fatalf("later agreeing evidence did not resolve the drift: %+v %v", status, err)
	}
}
