//go:build linux && switchyard_isolated_test

package etcd

import (
	"encoding/json"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
)

func signedSwitch(t *testing.T, key []byte, group string, sequence uint64) domain.SignedEgressSwitchObservation {
	t.Helper()
	from, to := int(sequence%2), int((sequence+1)%2)
	moment := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC).Add(time.Duration(sequence) * time.Second)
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

// A site's own records are written under site qualified keys, the other site's
// copies and unqualified records of an earlier layout are read with them, a
// record both sites hold is shown once, and the newest records win a bound.
func TestEgressSwitchHistoryMergesSiteQualifiedAndLegacyRecords(t *testing.T) {
	base, key, scope := egressSwitchStoreFixture(t)
	store := base.WithSiteID("dorm")
	const group = "0123456789abcdef"
	put := func(site string, sequence uint64) {
		t.Helper()
		raw, err := json.Marshal(signedSwitch(t, key, group, sequence))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.client.Put(t.Context(), egressSwitchHistoryKeyAt(store.root, site, scope, egressSwitchFixturePlan, group, sequence), string(raw)); err != nil {
			t.Fatal(err)
		}
	}
	put("", 1)       // written before sites were configured
	put("office", 2) // replicated from the other site
	put("office", 3)
	put("dorm", 3) // the node reported the same switch to both sites
	if err := store.RecordEgressSwitchObservation(t.Context(), signedSwitch(t, key, group, 4)); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordEgressSwitchObservation(t.Context(), signedSwitch(t, key, group, 5)); err != nil {
		t.Fatal(err)
	}
	history, err := store.EgressSwitchHistory(t.Context(), scope, egressSwitchFixturePlan, group)
	if err != nil {
		t.Fatal(err)
	}
	var got []uint64
	for _, h := range history {
		got = append(got, h.Sequence)
	}
	if want := []uint64{5, 4, 3, 2, 1}; len(got) != len(want) {
		t.Fatalf("merged history %v, want %v", got, want)
	} else {
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("merged history %v, want %v", got, want)
			}
		}
	}
	// The record this site wrote carries its site in the key.
	own, err := store.client.Get(t.Context(), egressSwitchHistoryKeyAt(store.root, "dorm", scope, egressSwitchFixturePlan, group, 5))
	if err != nil || len(own.Kvs) != 1 {
		t.Fatalf("own record is not site qualified: %v", err)
	}
	// The latest observation is the newest of the merged history, even when this
	// site's own latest record is older (the node's later reports reached the peer).
	raw, _ := json.Marshal(signedSwitch(t, key, group, 9))
	if _, err := store.client.Put(t.Context(), egressSwitchHistoryKeyAt(store.root, "office", scope, egressSwitchFixturePlan, group, 9), string(raw)); err != nil {
		t.Fatal(err)
	}
	latest, _, err := store.EgressSwitchRecords(t.Context(), scope, egressSwitchFixturePlan, group)
	if err != nil || latest.Observation.Sequence != 9 {
		t.Fatalf("latest observation %d: %v", latest.Observation.Sequence, err)
	}
}

func TestEgressSwitchHistoryStaysBoundedWithSiteQualifiedKeys(t *testing.T) {
	base, key, scope := egressSwitchStoreFixture(t)
	store := base.WithSiteID("dorm")
	const group = "0123456789abcdef"
	for seq := uint64(1); seq <= 70; seq++ {
		if err := store.RecordEgressSwitchObservation(t.Context(), signedSwitch(t, key, group, seq)); err != nil {
			t.Fatalf("record %d: %v", seq, err)
		}
	}
	history, err := store.EgressSwitchHistory(t.Context(), scope, egressSwitchFixturePlan, group)
	if err != nil || len(history) != 64 || history[0].Sequence != 70 || history[63].Sequence != 7 {
		t.Fatalf("history %d: %v", len(history), err)
	}
	rows, err := store.client.Get(t.Context(), egressSwitchObservationKey(store.root, scope, egressSwitchFixturePlan, group)+"/history/", clientv3.WithPrefix())
	if err != nil || len(rows.Kvs) != 64 {
		t.Fatalf("stored history is not bounded to 64: %v", err)
	}
}

func TestEgressSwitchAlertsMergeSitesAndStayBounded(t *testing.T) {
	base, key, scope := egressSwitchStoreFixture(t)
	store := base.WithSiteID("dorm")
	const group = "0123456789abcdef"
	alerts := map[uint64]domain.SignedEgressSwitchAlert{}
	for seq := uint64(1); seq <= 4; seq++ {
		alerts[seq] = egressAlertAt(t, key, scope, group, seq, 1)
	}
	for seq := uint64(1); seq <= 3; seq++ {
		if err := store.RecordEgressSwitchAlert(t.Context(), alerts[seq]); err != nil {
			t.Fatal(err)
		}
	}
	// The peer site's copy of alert 2 (the same signed record) and its own alert 4.
	for _, seq := range []uint64{2, 4} {
		raw, _ := json.Marshal(alerts[seq])
		if _, err := store.client.Put(t.Context(), egressSwitchAlertSequenceKeyAt(store.root, "office", scope, egressSwitchFixturePlan, group, seq), string(raw)); err != nil {
			t.Fatal(err)
		}
	}
	// Without an authorized switch EgressSwitchRecords returns nothing by design;
	// record one so the group has an observation, then read.
	if err := store.RecordEgressSwitchObservation(t.Context(), signedSwitch(t, key, group, 1)); err != nil {
		t.Fatal(err)
	}
	_, merged, err := store.EgressSwitchRecords(t.Context(), scope, egressSwitchFixturePlan, group)
	if err != nil {
		t.Fatal(err)
	}
	var seqs []uint64
	for _, a := range merged {
		seqs = append(seqs, a.Alert.Sequence)
	}
	if len(seqs) != 4 || seqs[0] != 1 || seqs[1] != 2 || seqs[2] != 3 || seqs[3] != 4 {
		t.Fatalf("merged alerts %v, want [1 2 3 4] without the duplicated 2", seqs)
	}
}
