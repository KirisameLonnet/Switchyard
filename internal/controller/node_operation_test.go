package controller

import (
	"errors"
	"strings"
	"sync"
	"testing"

	"switchyard/internal/domain"
)

func operationIdentity() domain.NodeOperationIdentity {
	return domain.NodeOperationIdentity{TenantID: "tenant", NodeID: "node", OperationID: "op", AuthorityEpoch: "epoch", NodeFence: 2, TargetRevision: 8, ExpectedCurrentRevision: 7, PlanHash: strings.Repeat("a", 64)}
}

func operation(phase domain.NodeOperationPhase) domain.NodeOperation {
	v := domain.NodeOperation{Identity: operationIdentity(), Phase: phase}
	if phase == domain.NodeOperationConfirmed {
		v.VerificationDigest = strings.Repeat("b", 64)
	}
	return v
}

func operationEvent(kind domain.NodeOperationEventKind) domain.NodeOperationEvent {
	v := domain.NodeOperationEvent{Identity: operationIdentity(), Kind: kind}
	if kind == domain.NodeVerified {
		v.VerificationDigest = strings.Repeat("b", 64)
	}
	return v
}

func TestNodeOperationTransitionMatrix(t *testing.T) {
	phases := []domain.NodeOperationPhase{domain.NodeOperationQueued, domain.NodeOperationPreparing, domain.NodeOperationPrepared, domain.NodeOperationActivating, domain.NodeOperationVerifying, domain.NodeOperationConfirmed, domain.NodeOperationFailed, domain.NodeOperationUncertain, domain.NodeOperationConflicted}
	events := []domain.NodeOperationEventKind{domain.NodeStartPreparing, domain.NodePrepared, domain.NodeStartActivating, domain.NodeActivated, domain.NodeVerified, domain.NodePrepareFailed, domain.NodeOutcomeUnknown, domain.NodeConflict}
	allowed := map[domain.NodeOperationPhase]map[domain.NodeOperationEventKind]domain.NodeOperationPhase{
		domain.NodeOperationQueued:     {domain.NodeStartPreparing: domain.NodeOperationPreparing, domain.NodePrepareFailed: domain.NodeOperationFailed, domain.NodeConflict: domain.NodeOperationConflicted},
		domain.NodeOperationPreparing:  {domain.NodePrepared: domain.NodeOperationPrepared, domain.NodePrepareFailed: domain.NodeOperationFailed, domain.NodeOutcomeUnknown: domain.NodeOperationUncertain, domain.NodeConflict: domain.NodeOperationConflicted},
		domain.NodeOperationPrepared:   {domain.NodeStartActivating: domain.NodeOperationActivating, domain.NodeOutcomeUnknown: domain.NodeOperationUncertain, domain.NodeConflict: domain.NodeOperationConflicted},
		domain.NodeOperationActivating: {domain.NodeActivated: domain.NodeOperationVerifying, domain.NodeOutcomeUnknown: domain.NodeOperationUncertain, domain.NodeConflict: domain.NodeOperationConflicted},
		domain.NodeOperationVerifying:  {domain.NodeVerified: domain.NodeOperationConfirmed, domain.NodeOutcomeUnknown: domain.NodeOperationUncertain, domain.NodeConflict: domain.NodeOperationConflicted},
		domain.NodeOperationConfirmed:  {domain.NodeVerified: domain.NodeOperationConfirmed},
	}
	for _, phase := range phases {
		for _, event := range events {
			t.Run(string(phase)+"/"+string(event), func(t *testing.T) {
				before := operation(phase)
				input := operationEvent(event)
				got, err := ProposeNodeOperation(before, input)
				want, ok := allowed[phase][event]
				if !ok {
					if !errors.Is(err, ErrNodeOperationClosed) || got != (domain.NodeOperationProposal{}) {
						t.Fatalf("disallowed transition: %+v %v", got, err)
					}
					return
				}
				if err != nil || got.Before != before || got.After.Identity != before.Identity || got.After.Phase != want || got.AlreadyConfirmed != (phase == domain.NodeOperationConfirmed) {
					t.Fatalf("unexpected proposal: %+v %v", got, err)
				}
				if want == domain.NodeOperationConfirmed && got.After.VerificationDigest != input.VerificationDigest {
					t.Fatal("verification digest not preserved")
				}
			})
		}
	}
}

func TestNodeOperationIdentityAndReceiptConflicts(t *testing.T) {
	for name, edit := range map[string]func(*domain.NodeOperationIdentity){
		"tenant":    func(v *domain.NodeOperationIdentity) { v.TenantID = "other" },
		"node":      func(v *domain.NodeOperationIdentity) { v.NodeID = "other" },
		"operation": func(v *domain.NodeOperationIdentity) { v.OperationID = "other" },
		"epoch":     func(v *domain.NodeOperationIdentity) { v.AuthorityEpoch = "old" },
		"old fence": func(v *domain.NodeOperationIdentity) { v.NodeFence-- },
		"new fence": func(v *domain.NodeOperationIdentity) { v.NodeFence++ },
		"plan":      func(v *domain.NodeOperationIdentity) { v.PlanHash = strings.Repeat("c", 64) },
		"target":    func(v *domain.NodeOperationIdentity) { v.TargetRevision++ },
		"current":   func(v *domain.NodeOperationIdentity) { v.ExpectedCurrentRevision-- },
	} {
		t.Run(name, func(t *testing.T) {
			event := operationEvent(domain.NodePrepared)
			edit(&event.Identity)
			if got, err := ProposeNodeOperation(operation(domain.NodeOperationPreparing), event); !errors.Is(err, ErrNodeOperationConflict) || got != (domain.NodeOperationProposal{}) {
				t.Fatalf("identity conflict accepted: %+v %v", got, err)
			}
		})
	}
	changed := operationEvent(domain.NodeVerified)
	changed.VerificationDigest = strings.Repeat("c", 64)
	if got, err := ProposeNodeOperation(operation(domain.NodeOperationConfirmed), changed); !errors.Is(err, ErrNodeOperationConflict) || got != (domain.NodeOperationProposal{}) {
		t.Fatalf("different receipt treated as replay: %+v %v", got, err)
	}
}

func TestPreparationUnknownRemainsFrozen(t *testing.T) {
	for _, phase := range []domain.NodeOperationPhase{domain.NodeOperationPreparing, domain.NodeOperationPrepared} {
		t.Run(string(phase), func(t *testing.T) {
			proposal, err := ProposeNodeOperation(operation(phase), operationEvent(domain.NodeOutcomeUnknown))
			if err != nil || proposal.After.Phase != domain.NodeOperationUncertain {
				t.Fatalf("unknown result not frozen: %+v %v", proposal, err)
			}
			for _, event := range []domain.NodeOperationEventKind{domain.NodeStartPreparing, domain.NodePrepared, domain.NodeStartActivating, domain.NodeActivated, domain.NodeVerified} {
				if got, err := ProposeNodeOperation(proposal.After, operationEvent(event)); !errors.Is(err, ErrNodeOperationClosed) || got != (domain.NodeOperationProposal{}) {
					t.Fatalf("uncertain operation resumed on %s: %+v %v", event, got, err)
				}
			}
		})
	}
}

func TestNodeOperationMalformedFailsClosed(t *testing.T) {
	for name, edit := range map[string]func(*domain.NodeOperation, *domain.NodeOperationEvent){
		"unknown phase":               func(o *domain.NodeOperation, _ *domain.NodeOperationEvent) { o.Phase = "unknown" },
		"unknown event":               func(_ *domain.NodeOperation, e *domain.NodeOperationEvent) { e.Kind = "unknown" },
		"missing confirmation digest": func(o *domain.NodeOperation, _ *domain.NodeOperationEvent) { o.Phase = domain.NodeOperationConfirmed },
		"digest before confirmation": func(o *domain.NodeOperation, _ *domain.NodeOperationEvent) {
			o.VerificationDigest = strings.Repeat("a", 64)
		},
		"digest on ordinary event": func(_ *domain.NodeOperation, e *domain.NodeOperationEvent) {
			e.VerificationDigest = strings.Repeat("b", 64)
		},
		"missing verification digest": func(_ *domain.NodeOperation, e *domain.NodeOperationEvent) { e.Kind = domain.NodeVerified },
		"zero fence":                  func(o *domain.NodeOperation, _ *domain.NodeOperationEvent) { o.Identity.NodeFence = 0 },
		"zero revision":               func(o *domain.NodeOperation, _ *domain.NodeOperationEvent) { o.Identity.TargetRevision = 0 },
		"nonmonotonic revision": func(o *domain.NodeOperation, _ *domain.NodeOperationEvent) {
			o.Identity.TargetRevision = o.Identity.ExpectedCurrentRevision
		},
		"bad plan hash": func(o *domain.NodeOperation, _ *domain.NodeOperationEvent) {
			o.Identity.PlanHash = strings.Repeat("G", 64)
		},
		"whitespace identity": func(o *domain.NodeOperation, _ *domain.NodeOperationEvent) { o.Identity.NodeID = " node" },
		"control identity":    func(o *domain.NodeOperation, _ *domain.NodeOperationEvent) { o.Identity.NodeID = "node\x00" },
	} {
		t.Run(name, func(t *testing.T) {
			before, event := operation(domain.NodeOperationQueued), operationEvent(domain.NodeStartPreparing)
			edit(&before, &event)
			if got, err := ProposeNodeOperation(before, event); !errors.Is(err, ErrNodeOperationInvalid) || got != (domain.NodeOperationProposal{}) {
				t.Fatalf("invalid input accepted: %+v %v", got, err)
			}
		})
	}
}

func TestNodeOperationConcurrentIndependentEvaluation(t *testing.T) {
	var wg sync.WaitGroup
	errorsCh := make(chan error, 32)
	for i := 0; i < cap(errorsCh); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			proposal, err := ProposeNodeOperation(operation(domain.NodeOperationPreparing), operationEvent(domain.NodePrepared))
			if err != nil || proposal.After.Phase != domain.NodeOperationPrepared {
				errorsCh <- errors.New("wrong proposal")
			}
		}()
	}
	wg.Wait()
	close(errorsCh)
	for err := range errorsCh {
		t.Fatal(err)
	}
}
