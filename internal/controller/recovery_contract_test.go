package controller

import (
	"errors"
	"fmt"
	"reflect"
	"sync"
	"testing"

	"switchyard/internal/domain"
)

func recoveryDigest(n int) string { return fmt.Sprintf("%064x", n) }
func recoveryIdentity() domain.RecoveryIdentity {
	return domain.RecoveryIdentity{TenantID: "tenant", RecoveryID: "recovery", AuthorityID: "independent-authority", PreviousEpoch: "epoch-old", NextEpoch: "epoch-new"}
}
func recoveryEvent(kind domain.RecoveryEventKind, n int, previous string) domain.RecoveryEvent {
	i := recoveryIdentity()
	e := domain.RecoveryEvent{Identity: i, Kind: kind, Proof: domain.RecoveryProof{Issuer: "evidence-provider", RecordID: fmt.Sprintf("record-%d", n), Revision: uint64(n), Digest: recoveryDigest(n), PreviousDigest: previous}}
	switch kind {
	case domain.RecoveryHeadAdvanced:
		e.Proof.Issuer = i.AuthorityID
		e.HeadBefore = domain.RecoveryHead{AuthorityID: i.AuthorityID, Epoch: i.PreviousEpoch, Revision: 2, Digest: recoveryDigest(20)}
		e.HeadAfter = domain.RecoveryHead{AuthorityID: i.AuthorityID, Epoch: i.NextEpoch, Revision: 3, Digest: recoveryDigest(3)}
	case domain.RecoveryReconciled:
		e.Reconciliation = domain.RecoveryReconciliation{IntentDigest: recoveryDigest(21), AuthorizationDigest: recoveryDigest(22), PolicyDigest: recoveryDigest(23), HistoryState: domain.RecoveryHistoryComplete, HistoryDigest: recoveryDigest(24), NodeManifestDigest: recoveryDigest(25)}
	case domain.RecoveryNodesVerified:
		e.ConfirmedNodeManifestDigest = recoveryDigest(25)
	}
	return e
}
func recoveryPath(t *testing.T) ([]domain.RecoveryState, []domain.RecoveryEvent) {
	t.Helper()
	initial, err := NewRecoveryState(recoveryIdentity())
	if err != nil {
		t.Fatal(err)
	}
	states := []domain.RecoveryState{initial}
	var events []domain.RecoveryEvent
	previous := ""
	for n, kind := range recoveryKinds {
		e := recoveryEvent(kind, n+1, previous)
		p, err := ProposeRecoveryStep(states[len(states)-1], e)
		if err != nil || p.Before != states[len(states)-1] || p.AlreadyRecorded {
			t.Fatalf("step %d: %+v %v", n, p, err)
		}
		states, events = append(states, p.After), append(events, e)
		previous = e.Proof.Digest
	}
	return states, events
}

func TestRecoveryStrictOrderAndExactRetry(t *testing.T) {
	states, events := recoveryPath(t)
	for i, s := range states {
		if s.Phase != recoveryPhases[i] || int(s.Count) != i {
			t.Fatalf("phase %d: %+v", i, s)
		}
		for j, event := range events {
			p, err := ProposeRecoveryStep(s, event)
			switch {
			case i > 0 && j == i-1:
				if err != nil || !p.AlreadyRecorded || p.Before != s || p.After != s {
					t.Fatalf("retry %d/%d: %+v %v", i, j, p, err)
				}
			case i < len(events) && j == i:
				if err != nil || p.After != states[i+1] || p.AlreadyRecorded {
					t.Fatalf("advance %d/%d: %+v %v", i, j, p, err)
				}
			default:
				if !errors.Is(err, ErrRecoveryClosed) || p != (domain.RecoveryProposal{}) {
					t.Fatalf("jump %d/%d: %+v %v", i, j, p, err)
				}
			}
		}
	}
	changed := events[0]
	changed.Proof.RecordID = "different"
	if p, err := ProposeRecoveryStep(states[1], changed); !errors.Is(err, ErrRecoveryConflict) || p != (domain.RecoveryProposal{}) {
		t.Fatalf("changed retry: %+v %v", p, err)
	}
}

func TestRecoveryEvidenceFailsClosed(t *testing.T) {
	states, events := recoveryPath(t)
	for name, tc := range map[string]struct {
		stage int
		edit  func(*domain.RecoveryEvent)
		want  error
	}{
		"missing evidence":       {0, func(e *domain.RecoveryEvent) { e.Proof = domain.RecoveryProof{} }, ErrRecoveryUnknown},
		"different tenant":       {0, func(e *domain.RecoveryEvent) { e.Identity.TenantID = "other" }, ErrRecoveryConflict},
		"different recovery":     {0, func(e *domain.RecoveryEvent) { e.Identity.RecoveryID = "other" }, ErrRecoveryConflict},
		"wrong predecessor":      {1, func(e *domain.RecoveryEvent) { e.Proof.PreviousDigest = recoveryDigest(99) }, ErrRecoveryConflict},
		"reused evidence digest": {1, func(e *domain.RecoveryEvent) { e.Proof.Digest = events[0].Proof.Digest }, ErrRecoveryConflict},
		"reused evidence identity": {1, func(e *domain.RecoveryEvent) {
			e.Proof.Issuer, e.Proof.RecordID = events[0].Proof.Issuer, events[0].Proof.RecordID
		}, ErrRecoveryConflict},
		"wrong authority":        {2, func(e *domain.RecoveryEvent) { e.HeadAfter.AuthorityID = "other" }, ErrRecoveryConflict},
		"old epoch":              {2, func(e *domain.RecoveryEvent) { e.HeadAfter.Epoch = e.HeadBefore.Epoch }, ErrRecoveryConflict},
		"rolled-back head":       {2, func(e *domain.RecoveryEvent) { e.HeadAfter.Revision = e.HeadBefore.Revision }, ErrRecoveryUnknown},
		"head proof differs":     {2, func(e *domain.RecoveryEvent) { e.Proof.Digest = recoveryDigest(99) }, ErrRecoveryUnknown},
		"missing intent":         {3, func(e *domain.RecoveryEvent) { e.Reconciliation.IntentDigest = "" }, ErrRecoveryUnknown},
		"missing authorization":  {3, func(e *domain.RecoveryEvent) { e.Reconciliation.AuthorizationDigest = "" }, ErrRecoveryUnknown},
		"missing policy":         {3, func(e *domain.RecoveryEvent) { e.Reconciliation.PolicyDigest = "" }, ErrRecoveryUnknown},
		"missing history":        {3, func(e *domain.RecoveryEvent) { e.Reconciliation.HistoryState = domain.RecoveryHistoryUnknown }, ErrRecoveryUnknown},
		"missing history digest": {3, func(e *domain.RecoveryEvent) { e.Reconciliation.HistoryDigest = "" }, ErrRecoveryUnknown},
		"missing target nodes":   {3, func(e *domain.RecoveryEvent) { e.Reconciliation.NodeManifestDigest = "" }, ErrRecoveryUnknown},
		"unknown node receipts":  {4, func(e *domain.RecoveryEvent) { e.ConfirmedNodeManifestDigest = "" }, ErrRecoveryUnknown},
		"different node set":     {4, func(e *domain.RecoveryEvent) { e.ConfirmedNodeManifestDigest = recoveryDigest(90) }, ErrRecoveryConflict},
		"unexpected data":        {5, func(e *domain.RecoveryEvent) { e.HeadBefore.Epoch = "unexpected" }, ErrRecoveryInvalid},
	} {
		t.Run(name, func(t *testing.T) {
			e := events[tc.stage]
			tc.edit(&e)
			p, err := ProposeRecoveryStep(states[tc.stage], e)
			if !errors.Is(err, tc.want) || p != (domain.RecoveryProposal{}) {
				t.Fatalf("accepted: %+v %v", p, err)
			}
		})
	}
}

func TestRecoveryRejectsMalformedHistoryAndIdentity(t *testing.T) {
	states, events := recoveryPath(t)
	for name, edit := range map[string]func(*domain.RecoveryState){
		"bad phase":        func(s *domain.RecoveryState) { s.Phase = domain.RecoveryActivationProposed },
		"extra tail":       func(s *domain.RecoveryState) { s.Events[5] = events[5] },
		"tampered history": func(s *domain.RecoveryState) { s.Events[0].Proof.Digest = recoveryDigest(99) },
		"changed tenant":   func(s *domain.RecoveryState) { s.Events[0].Identity.TenantID = "other" },
		"too many stages":  func(s *domain.RecoveryState) { s.Count = 255 },
	} {
		t.Run(name, func(t *testing.T) {
			state := states[2]
			edit(&state)
			if p, err := ProposeRecoveryStep(state, events[2]); !errors.Is(err, ErrRecoveryInvalid) || p != (domain.RecoveryProposal{}) {
				t.Fatalf("malformed accepted: %+v %v", p, err)
			}
		})
	}
	for name, edit := range map[string]func(*domain.RecoveryIdentity){
		"empty tenant": func(i *domain.RecoveryIdentity) { i.TenantID = "" },
		"reused epoch": func(i *domain.RecoveryIdentity) { i.NextEpoch = i.PreviousEpoch },
		"invalid UTF8": func(i *domain.RecoveryIdentity) { i.RecoveryID = "\xff" },
		"control":      func(i *domain.RecoveryIdentity) { i.AuthorityID = "authority\x00" },
	} {
		t.Run(name, func(t *testing.T) {
			id := recoveryIdentity()
			edit(&id)
			if s, err := NewRecoveryState(id); !errors.Is(err, ErrRecoveryInvalid) || s != (domain.RecoveryState{}) {
				t.Fatalf("invalid identity accepted: %+v %v", s, err)
			}
		})
	}
}

func TestRecoveryPureConcurrentAssessment(t *testing.T) {
	states, events := recoveryPath(t)
	var wg sync.WaitGroup
	errs := make(chan error, 32)
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p, err := ProposeRecoveryStep(states[3], events[3])
			if err != nil || p.After != states[4] {
				errs <- errors.New("unexpected proposal")
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

func TestRecoveryContentChainDetectsReconciliationChanges(t *testing.T) {
	states, events := recoveryPath(t)
	for name, change := range map[string]func(*domain.RecoveryReconciliation){
		"intent":        func(r *domain.RecoveryReconciliation) { r.IntentDigest = recoveryDigest(110) },
		"authorization": func(r *domain.RecoveryReconciliation) { r.AuthorizationDigest = recoveryDigest(111) },
		"policy":        func(r *domain.RecoveryReconciliation) { r.PolicyDigest = recoveryDigest(112) },
		"history":       func(r *domain.RecoveryReconciliation) { r.HistoryDigest = recoveryDigest(113) },
	} {
		t.Run(name, func(t *testing.T) {
			state := states[5]
			change(&state.Events[3].Reconciliation)
			if p, err := ProposeRecoveryStep(state, events[5]); !errors.Is(err, ErrRecoveryInvalid) || p != (domain.RecoveryProposal{}) {
				t.Fatalf("altered event accepted: %+v %v", p, err)
			}
			// Recomputing only the modified record must not repair its successor.
			state.RecordDigests[3] = recoveryRecordDigest(state.RecordDigests[2], state.Events[3])
			if p, err := ProposeRecoveryStep(state, events[5]); !errors.Is(err, ErrRecoveryInvalid) || p != (domain.RecoveryProposal{}) {
				t.Fatalf("broken successor accepted: %+v %v", p, err)
			}
		})
	}
	state := states[5]
	state.RecordDigests[5] = recoveryDigest(200)
	if p, err := ProposeRecoveryStep(state, events[5]); !errors.Is(err, ErrRecoveryInvalid) || p != (domain.RecoveryProposal{}) {
		t.Fatalf("unexpected tail digest accepted: %+v %v", p, err)
	}
}

func TestRecoveryRecordDigestIncludesEveryField(t *testing.T) {
	// Keep this test aligned with the versioned, explicit record encoding when
	// changing domain types, so a newly added field cannot silently be omitted.
	for _, tc := range []struct {
		value any
		count int
	}{
		{domain.RecoveryEvent{}, 7}, {domain.RecoveryIdentity{}, 5},
		{domain.RecoveryProof{}, 5}, {domain.RecoveryHead{}, 4}, {domain.RecoveryReconciliation{}, 6},
	} {
		if got := reflect.TypeOf(tc.value).NumField(); got != tc.count {
			t.Fatalf("%T has %d fields; update the versioned encoding", tc.value, got)
		}
	}
	base := recoveryEvent(domain.RecoveryReconciled, 4, recoveryDigest(3))
	want := recoveryRecordDigest(recoveryDigest(1), base)
	if want != recoveryRecordDigest(recoveryDigest(1), base) || want == recoveryRecordDigest(recoveryDigest(2), base) {
		t.Fatal("digest is not deterministic or predecessor is omitted")
	}
	for name, change := range map[string]func(*domain.RecoveryEvent){
		"tenant":             func(e *domain.RecoveryEvent) { e.Identity.TenantID += "x" },
		"recovery":           func(e *domain.RecoveryEvent) { e.Identity.RecoveryID += "x" },
		"authority":          func(e *domain.RecoveryEvent) { e.Identity.AuthorityID += "x" },
		"old epoch":          func(e *domain.RecoveryEvent) { e.Identity.PreviousEpoch += "x" },
		"new epoch":          func(e *domain.RecoveryEvent) { e.Identity.NextEpoch += "x" },
		"kind":               func(e *domain.RecoveryEvent) { e.Kind += "x" },
		"issuer":             func(e *domain.RecoveryEvent) { e.Proof.Issuer += "x" },
		"record":             func(e *domain.RecoveryEvent) { e.Proof.RecordID += "x" },
		"proof digest":       func(e *domain.RecoveryEvent) { e.Proof.Digest += "x" },
		"proof predecessor":  func(e *domain.RecoveryEvent) { e.Proof.PreviousDigest += "x" },
		"proof revision":     func(e *domain.RecoveryEvent) { e.Proof.Revision++ },
		"old head authority": func(e *domain.RecoveryEvent) { e.HeadBefore.AuthorityID = "x" },
		"old head epoch":     func(e *domain.RecoveryEvent) { e.HeadBefore.Epoch = "x" },
		"old head digest":    func(e *domain.RecoveryEvent) { e.HeadBefore.Digest = "x" },
		"old head revision":  func(e *domain.RecoveryEvent) { e.HeadBefore.Revision++ },
		"new head authority": func(e *domain.RecoveryEvent) { e.HeadAfter.AuthorityID = "x" },
		"new head epoch":     func(e *domain.RecoveryEvent) { e.HeadAfter.Epoch = "x" },
		"new head digest":    func(e *domain.RecoveryEvent) { e.HeadAfter.Digest = "x" },
		"new head revision":  func(e *domain.RecoveryEvent) { e.HeadAfter.Revision++ },
		"intent":             func(e *domain.RecoveryEvent) { e.Reconciliation.IntentDigest += "x" },
		"authorization":      func(e *domain.RecoveryEvent) { e.Reconciliation.AuthorizationDigest += "x" },
		"policy":             func(e *domain.RecoveryEvent) { e.Reconciliation.PolicyDigest += "x" },
		"history state":      func(e *domain.RecoveryEvent) { e.Reconciliation.HistoryState += "x" },
		"history digest":     func(e *domain.RecoveryEvent) { e.Reconciliation.HistoryDigest += "x" },
		"node manifest":      func(e *domain.RecoveryEvent) { e.Reconciliation.NodeManifestDigest += "x" },
		"node confirmation":  func(e *domain.RecoveryEvent) { e.ConfirmedNodeManifestDigest = "x" },
	} {
		t.Run(name, func(t *testing.T) {
			event := base
			change(&event)
			if recoveryRecordDigest(recoveryDigest(1), event) == want {
				t.Fatal("field omitted from digest")
			}
		})
	}
}

func TestRecoveryRecordDigestFixedVectors(t *testing.T) {
	// Values were generated independently using Python hashlib and struct:
	// UTF-8 byte lengths and integers are unsigned 64-bit big-endian; every
	// string is prefixed by its byte length. These are encoding vectors, not
	// authenticated evidence or examples of valid recovery events.
	for _, tc := range []struct {
		name                        string
		tenant, recovery, authority string
		want                        string
	}{
		{"empty strings", "", "", "", "33f365ed4f4b36d42500f744ed71090ae7a192ddb67ed168a304e1cc7eec5490"},
		{"UTF-8 and first boundary", "a", "bc", "权威", "9e1033c512463209eef04be68b9ab99e3a4c62476f6750b9ba79c2402ea65a73"},
		{"UTF-8 and shifted boundary", "ab", "c", "权威", "bb8d57913383ad6e1f83a571a8002292d7b32e172e292997394d52e0686917ee"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := domain.RecoveryEvent{Identity: domain.RecoveryIdentity{TenantID: tc.tenant, RecoveryID: tc.recovery, AuthorityID: tc.authority}}
			if got := recoveryRecordDigest("", e); got != tc.want {
				t.Fatalf("digest = %s, want %s", got, tc.want)
			}
		})
	}
}
