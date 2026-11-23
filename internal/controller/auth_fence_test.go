package controller

import (
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func fenceFixture() (domain.ObservedAuthFence, domain.TrustedAuthEpoch, domain.AuthPreparedChange, domain.AuthAppliedEvidence) {
	snapshot := domain.AuthSnapshot{PGRevision: 4, StateDigest: strings.Repeat("a", 64), PolicyVersion: "policy-1", PolicyDigest: strings.Repeat("b", 64)}
	op := domain.AuthFenceOperation{ID: "op-1", ChangeDigest: strings.Repeat("c", 64), BaseGeneration: 7, BaseSnapshot: snapshot, PreparationRevision: 8}
	fence := domain.ObservedAuthFence{Revision: 20, Fence: domain.AuthFence{TenantID: "tenant", AuthorityEpoch: "epoch-1", Generation: 7, Phase: domain.AuthFenceActive, Snapshot: snapshot}}
	epoch := domain.TrustedAuthEpoch{TenantID: "tenant", Epoch: "epoch-1", Revision: 30}
	prepared := domain.AuthPreparedChange{TenantID: "tenant", AuthorityEpoch: "epoch-1", Operation: op, Verified: true}
	applied := domain.AuthAppliedEvidence{TenantID: "tenant", AuthorityEpoch: "epoch-1", Generation: 8, Operation: op, Verified: true,
		Snapshot: domain.AuthSnapshot{PGRevision: 5, StateDigest: strings.Repeat("d", 64), PolicyVersion: "policy-2", PolicyDigest: strings.Repeat("e", 64)}}
	return fence, epoch, prepared, applied
}

func decisionFor(fence domain.AuthFence) domain.AuthDecisionEvidence {
	return domain.AuthDecisionEvidence{TenantID: fence.TenantID, ActorID: "actor", ResourceID: "resource", Operation: "commit", AuthorityEpoch: fence.AuthorityEpoch, Generation: fence.Generation, Snapshot: fence.Snapshot, Verified: true, Allowed: true}
}

func fenceUse(fence domain.AuthFence) domain.AuthUseRequest {
	return domain.AuthUseRequest{TenantID: fence.TenantID, ActorID: "actor", ResourceID: "resource", Operation: "commit"}
}

func advanceFence(t *testing.T, observed domain.ObservedAuthFence, proposal domain.AuthFenceProposal) domain.ObservedAuthFence {
	t.Helper()
	if proposal.Disposition != domain.AuthFenceAdvance || proposal.Next == nil || proposal.Preconditions.FenceRevision != observed.Revision {
		t.Fatalf("not an advance proposal: %#v", proposal)
	}
	return domain.ObservedAuthFence{Fence: *proposal.Next, Revision: observed.Revision + 1}
}

func TestAuthFenceTransitionAndRetries(t *testing.T) {
	active, epoch, prepared, evidence := fenceFixture()
	original := active
	before, err := AuthorizeFenceUse(active, epoch, fenceUse(active.Fence), decisionFor(active.Fence))
	if err != nil || before.FenceRevision != 20 || before.EpochRevision != 30 {
		t.Fatalf("active use: %#v, %v", before, err)
	}
	begin, err := BeginAuthChange(active, epoch, prepared)
	if err != nil {
		t.Fatal(err)
	}
	transition := advanceFence(t, active, begin)
	if active != original || transition.Fence.Phase != domain.AuthFenceTransition || transition.Fence.Generation != 8 || transition.Fence.Snapshot != active.Fence.Snapshot || transition.Fence.Operation != prepared.Operation {
		t.Fatalf("bad transition or mutated input: %#v", transition)
	}
	if _, err := AuthorizeFenceUse(transition, epoch, fenceUse(active.Fence), decisionFor(active.Fence)); !errors.Is(err, ErrFenceClosed) {
		t.Fatalf("transition accepted use: %v", err)
	}
	retry, err := BeginAuthChange(transition, epoch, prepared)
	if err != nil || retry.Disposition != domain.AuthFenceAlreadyTransition || retry.Next != nil || retry.Preconditions.FenceRevision != transition.Revision {
		t.Fatalf("transition retry: %#v, %v", retry, err)
	}
	if _, err := ActivateAuthFence(transition, epoch, evidence); !errors.Is(err, ErrFenceClosed) {
		t.Fatalf("activation skipped verified stage: %v", err)
	}
	verify, err := RecordAuthApplied(transition, epoch, evidence)
	if err != nil {
		t.Fatal(err)
	}
	verified := advanceFence(t, transition, verify)
	if verified.Fence.Phase != domain.AuthFenceAppliedVerified || verified.Fence.Snapshot != evidence.Snapshot {
		t.Fatalf("verified state: %#v", verified)
	}
	if _, err := AuthorizeFenceUse(verified, epoch, fenceUse(verified.Fence), decisionFor(verified.Fence)); !errors.Is(err, ErrFenceClosed) {
		t.Fatalf("applied but unactivated fence accepted use: %v", err)
	}
	retry, err = RecordAuthApplied(verified, epoch, evidence)
	if err != nil || retry.Disposition != domain.AuthFenceAlreadyVerified || retry.Next != nil || retry.Preconditions.FenceRevision != verified.Revision {
		t.Fatalf("verification retry: %#v, %v", retry, err)
	}
	activate, err := ActivateAuthFence(verified, epoch, evidence)
	if err != nil {
		t.Fatal(err)
	}
	newActive := advanceFence(t, verified, activate)
	if newActive.Fence.Phase != domain.AuthFenceActive || newActive.Fence.Generation != 8 || newActive.Fence.Operation != prepared.Operation {
		t.Fatalf("activation: %#v", newActive)
	}
	if _, err := AuthorizeFenceUse(newActive, epoch, fenceUse(newActive.Fence), decisionFor(active.Fence)); !errors.Is(err, ErrFenceConflict) {
		t.Fatalf("old decision accepted: %v", err)
	}
	if _, err := AuthorizeFenceUse(newActive, epoch, fenceUse(newActive.Fence), decisionFor(newActive.Fence)); err != nil {
		t.Fatalf("new decision rejected: %v", err)
	}
	for _, retryFn := range []func() (domain.AuthFenceProposal, error){
		func() (domain.AuthFenceProposal, error) { return BeginAuthChange(newActive, epoch, prepared) },
		func() (domain.AuthFenceProposal, error) { return RecordAuthApplied(newActive, epoch, evidence) },
		func() (domain.AuthFenceProposal, error) { return ActivateAuthFence(newActive, epoch, evidence) },
	} {
		got, err := retryFn()
		if err != nil || got.Disposition != domain.AuthFenceAlreadyActive || got.Next != nil || got.Preconditions.FenceRevision != newActive.Revision {
			t.Fatalf("completed retry: %#v, %v", got, err)
		}
	}
}

func TestAuthFenceRejectsUnknownChangedOrOutOfOrderEvidence(t *testing.T) {
	active, epoch, prepared, evidence := fenceFixture()
	begin, err := BeginAuthChange(active, epoch, prepared)
	if err != nil {
		t.Fatal(err)
	}
	transition := advanceFence(t, active, begin)
	tests := []struct {
		name   string
		change func(*domain.AuthAppliedEvidence)
		want   error
	}{
		{"unverified", func(e *domain.AuthAppliedEvidence) { e.Verified = false }, ErrFenceUnknown},
		{"other tenant", func(e *domain.AuthAppliedEvidence) { e.TenantID = "other" }, ErrFenceConflict},
		{"other epoch", func(e *domain.AuthAppliedEvidence) { e.AuthorityEpoch = "epoch-old" }, ErrFenceConflict},
		{"old generation", func(e *domain.AuthAppliedEvidence) { e.Generation-- }, ErrFenceConflict},
		{"other operation", func(e *domain.AuthAppliedEvidence) { e.Operation.ID = "other" }, ErrFenceConflict},
		{"changed operation digest", func(e *domain.AuthAppliedEvidence) { e.Operation.ChangeDigest = strings.Repeat("1", 64) }, ErrFenceConflict},
		{"changed preparation revision", func(e *domain.AuthAppliedEvidence) { e.Operation.PreparationRevision++ }, ErrFenceConflict},
		{"stale database revision", func(e *domain.AuthAppliedEvidence) { e.Snapshot.PGRevision = 4 }, ErrFenceConflict},
		{"invalid policy digest", func(e *domain.AuthAppliedEvidence) { e.Snapshot.PolicyDigest = "unknown" }, ErrFenceInvalid},
		{"missing policy version", func(e *domain.AuthAppliedEvidence) { e.Snapshot.PolicyVersion = "" }, ErrFenceInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := evidence
			tt.change(&e)
			got, err := RecordAuthApplied(transition, epoch, e)
			if !errors.Is(err, tt.want) || got != (domain.AuthFenceProposal{}) {
				t.Fatalf("got %#v, %v; want %v and no proposal", got, err, tt.want)
			}
		})
	}
	if got, err := RecordAuthApplied(active, epoch, evidence); !errors.Is(err, ErrFenceConflict) || got.Next != nil {
		t.Fatalf("applied before transition: %#v, %v", got, err)
	}
	verify, err := RecordAuthApplied(transition, epoch, evidence)
	if err != nil {
		t.Fatal(err)
	}
	verified := advanceFence(t, transition, verify)
	changed := evidence
	changed.Snapshot.StateDigest = strings.Repeat("f", 64)
	if _, err := ActivateAuthFence(verified, epoch, changed); !errors.Is(err, ErrFenceConflict) {
		t.Fatalf("changed state accepted at activation: %v", err)
	}
	changed = evidence
	changed.Verified = false
	if _, err := ActivateAuthFence(verified, epoch, changed); !errors.Is(err, ErrFenceUnknown) {
		t.Fatalf("activation without fresh verification: %v", err)
	}
}

func TestAuthFenceRejectsOperationConflictsAndStaleEpoch(t *testing.T) {
	active, epoch, prepared, _ := fenceFixture()
	begin, err := BeginAuthChange(active, epoch, prepared)
	if err != nil {
		t.Fatal(err)
	}
	transition := advanceFence(t, active, begin)
	tests := []struct {
		name   string
		fence  domain.ObservedAuthFence
		epoch  domain.TrustedAuthEpoch
		change domain.AuthPreparedChange
		want   error
	}{
		{"missing trust", active, domain.TrustedAuthEpoch{}, prepared, ErrFenceUnknown},
		{"different trusted epoch", active, domain.TrustedAuthEpoch{TenantID: "tenant", Epoch: "new-epoch", Revision: 31}, prepared, ErrFenceConflict},
		{"scope mismatch", active, epoch, func() domain.AuthPreparedChange { p := prepared; p.TenantID = "other"; return p }(), ErrFenceConflict},
		{"unverified prepared", active, epoch, func() domain.AuthPreparedChange { p := prepared; p.Verified = false; return p }(), ErrFenceUnknown},
		{"same ID changed digest", transition, epoch, func() domain.AuthPreparedChange {
			p := prepared
			p.Operation.ChangeDigest = strings.Repeat("f", 64)
			return p
		}(), ErrFenceConflict},
		{"another operation during transition", transition, epoch, func() domain.AuthPreparedChange { p := prepared; p.Operation.ID = "op-2"; return p }(), ErrFenceClosed},
		{"old base", active, epoch, func() domain.AuthPreparedChange { p := prepared; p.Operation.BaseGeneration--; return p }(), ErrFenceConflict},
		{"changed base snapshot", active, epoch, func() domain.AuthPreparedChange {
			p := prepared
			p.Operation.BaseSnapshot.PolicyVersion = "stale"
			return p
		}(), ErrFenceConflict},
		{"missing prepare revision", active, epoch, func() domain.AuthPreparedChange { p := prepared; p.Operation.PreparationRevision = 0; return p }(), ErrFenceInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := BeginAuthChange(tt.fence, tt.epoch, tt.change)
			if !errors.Is(err, tt.want) || got != (domain.AuthFenceProposal{}) {
				t.Fatalf("got %#v, %v; want %v", got, err, tt.want)
			}
		})
	}
	active.Fence.Generation = math.MaxUint64
	prepared.Operation.BaseGeneration = math.MaxUint64
	if _, err := BeginAuthChange(active, epoch, prepared); !errors.Is(err, ErrFenceConflict) {
		t.Fatalf("overflow not rejected: %v", err)
	}
}

func TestAuthFenceInvalidStatesAndDecisionsFailClosed(t *testing.T) {
	active, epoch, _, _ := fenceFixture()
	for _, change := range []func(*domain.ObservedAuthFence){
		func(f *domain.ObservedAuthFence) { f.Revision = 0 },
		func(f *domain.ObservedAuthFence) { f.Fence.TenantID = "" },
		func(f *domain.ObservedAuthFence) { f.Fence.Generation = 0 },
		func(f *domain.ObservedAuthFence) { f.Fence.Phase = "unknown" },
		func(f *domain.ObservedAuthFence) { f.Fence.Phase = domain.AuthFenceTransition },
		func(f *domain.ObservedAuthFence) { f.Fence.Snapshot.StateDigest = strings.Repeat("A", 64) },
		func(f *domain.ObservedAuthFence) { f.Fence.Snapshot.PGRevision = 0 },
	} {
		bad := active
		change(&bad)
		got, err := AuthorizeFenceUse(bad, epoch, fenceUse(bad.Fence), decisionFor(bad.Fence))
		if !errors.Is(err, ErrFenceInvalid) || got != (domain.AuthFencePreconditions{}) {
			t.Fatalf("invalid state accepted: %#v, %v", got, err)
		}
	}
	for _, change := range []func(*domain.AuthDecisionEvidence){
		func(d *domain.AuthDecisionEvidence) { d.Verified = false },
		func(d *domain.AuthDecisionEvidence) { d.Allowed = false },
		func(d *domain.AuthDecisionEvidence) { d.TenantID = "other" },
		func(d *domain.AuthDecisionEvidence) { d.ActorID = "other" },
		func(d *domain.AuthDecisionEvidence) { d.ResourceID = "other" },
		func(d *domain.AuthDecisionEvidence) { d.Operation = "install" },
		func(d *domain.AuthDecisionEvidence) { d.ActorID = "" },
		func(d *domain.AuthDecisionEvidence) { d.ResourceID = "" },
		func(d *domain.AuthDecisionEvidence) { d.Operation = "" },
		func(d *domain.AuthDecisionEvidence) { d.AuthorityEpoch = "old" },
		func(d *domain.AuthDecisionEvidence) { d.Generation++ },
		func(d *domain.AuthDecisionEvidence) { d.Snapshot.PolicyDigest = strings.Repeat("f", 64) },
	} {
		d := decisionFor(active.Fence)
		change(&d)
		got, err := AuthorizeFenceUse(active, epoch, fenceUse(active.Fence), d)
		if err == nil || got != (domain.AuthFencePreconditions{}) {
			t.Fatalf("invalid decision accepted: %#v, %v", got, err)
		}
	}
}

func TestAuthFenceDecisionMustMatchActorResourceAndOperation(t *testing.T) {
	active, epoch, _, _ := fenceFixture()
	for name, change := range map[string]func(*domain.AuthUseRequest){
		"different tenant":    func(r *domain.AuthUseRequest) { r.TenantID = "other" },
		"different actor":     func(r *domain.AuthUseRequest) { r.ActorID = "other" },
		"different resource":  func(r *domain.AuthUseRequest) { r.ResourceID = "other" },
		"different operation": func(r *domain.AuthUseRequest) { r.Operation = "install" },
		"missing tenant":      func(r *domain.AuthUseRequest) { r.TenantID = " " },
		"missing actor":       func(r *domain.AuthUseRequest) { r.ActorID = " " },
		"missing resource":    func(r *domain.AuthUseRequest) { r.ResourceID = " " },
		"missing operation":   func(r *domain.AuthUseRequest) { r.Operation = " " },
	} {
		t.Run(name, func(t *testing.T) {
			request := fenceUse(active.Fence)
			change(&request)
			got, err := AuthorizeFenceUse(active, epoch, request, decisionFor(active.Fence))
			if err == nil || got != (domain.AuthFencePreconditions{}) {
				t.Fatalf("request mismatch accepted: %#v, %v", got, err)
			}
		})
	}
}

func TestAuthFenceCASPreconditionsModel(t *testing.T) {
	active, epoch, prepared, _ := fenceFixture()
	decision, err := AuthorizeFenceUse(active, epoch, fenceUse(active.Fence), decisionFor(active.Fence))
	if err != nil {
		t.Fatal(err)
	}
	begin, err := BeginAuthChange(active, epoch, prepared)
	if err != nil {
		t.Fatal(err)
	}
	transition := advanceFence(t, active, begin)
	canCommit := func(p domain.AuthFencePreconditions, f domain.ObservedAuthFence, e domain.TrustedAuthEpoch) bool {
		return p.TenantID == f.Fence.TenantID && p.AuthorityEpoch == f.Fence.AuthorityEpoch && p.FenceRevision == f.Revision && p.EpochRevision == e.Revision
	}
	if !canCommit(decision, active, epoch) || canCommit(decision, transition, epoch) {
		t.Fatal("old decision was not fenced by transition revision")
	}
	newEpoch := epoch
	newEpoch.Revision++
	if canCommit(decision, active, newEpoch) {
		t.Fatal("old decision was not fenced by epoch revision")
	}
	// A successful assessment is only a proposal, and must not mutate its input.
	_, _, preparedAgain, _ := fenceFixture()
	if !reflect.DeepEqual(prepared, preparedAgain) {
		t.Fatal("prepared operation was mutated")
	}
}

func TestAuthFenceOldOperationCannotReplayAfterLaterGeneration(t *testing.T) {
	active, epoch, first, applied := fenceFixture()
	begin, err := BeginAuthChange(active, epoch, first)
	if err != nil {
		t.Fatal(err)
	}
	transition := advanceFence(t, active, begin)
	verify, err := RecordAuthApplied(transition, epoch, applied)
	if err != nil {
		t.Fatal(err)
	}
	verified := advanceFence(t, transition, verify)
	activate, err := ActivateAuthFence(verified, epoch, applied)
	if err != nil {
		t.Fatal(err)
	}
	current := advanceFence(t, verified, activate)
	second := domain.AuthPreparedChange{TenantID: "tenant", AuthorityEpoch: "epoch-1", Verified: true, Operation: domain.AuthFenceOperation{
		ID: "op-2", ChangeDigest: strings.Repeat("f", 64), BaseGeneration: current.Fence.Generation, BaseSnapshot: current.Fence.Snapshot, PreparationRevision: 10,
	}}
	begin, err = BeginAuthChange(current, epoch, second)
	if err != nil {
		t.Fatal(err)
	}
	transition = advanceFence(t, current, begin)
	if _, err := BeginAuthChange(transition, epoch, first); !errors.Is(err, ErrFenceClosed) {
		t.Fatalf("old operation reopened during new transition: %v", err)
	}
	if _, err := RecordAuthApplied(transition, epoch, applied); !errors.Is(err, ErrFenceConflict) {
		t.Fatalf("old applied evidence accepted in new transition: %v", err)
	}
	newApplied := domain.AuthAppliedEvidence{TenantID: "tenant", AuthorityEpoch: "epoch-1", Generation: transition.Fence.Generation, Operation: second.Operation, Verified: true,
		Snapshot: domain.AuthSnapshot{PGRevision: 6, StateDigest: applied.Snapshot.StateDigest, PolicyVersion: applied.Snapshot.PolicyVersion, PolicyDigest: applied.Snapshot.PolicyDigest}}
	verify, err = RecordAuthApplied(transition, epoch, newApplied)
	if err != nil {
		t.Fatal(err)
	}
	verified = advanceFence(t, transition, verify)
	activate, err = ActivateAuthFence(verified, epoch, newApplied)
	if err != nil {
		t.Fatal(err)
	}
	current = advanceFence(t, verified, activate)
	if _, err := BeginAuthChange(current, epoch, first); !errors.Is(err, ErrFenceConflict) {
		t.Fatalf("old operation accepted after new generation: %v", err)
	}
	if _, err := AuthorizeFenceUse(current, epoch, fenceUse(current.Fence), decisionFor(active.Fence)); !errors.Is(err, ErrFenceConflict) {
		t.Fatalf("old authorization accepted after reversion to similar contents: %v", err)
	}
}
