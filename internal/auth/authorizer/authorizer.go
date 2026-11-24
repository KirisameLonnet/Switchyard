// Package authorizer supplies the control plane authorization decisions
// from verified facts: each tenant's fenced authorization snapshot, its
// generation and the trusted epoch, evaluated through the fixed grant
// models of this system. It establishes no facts of its own.
package authorizer

import (
	"context"
	"sync"

	"switchyard/internal/auth/commitpolicy"
	"switchyard/internal/auth/policy"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/inventory"
)

// Facts supplies the fenced authorization state. Every read must be
// linearizable and must compare the returned fence and epoch atomically (or
// via an equivalent exclusive check); this package adds no such promise.
type Facts interface {
	// ReadFence returns the tenant's current fence and the trusted epoch,
	// each together with its revision. A changed or invalid state is an
	// error, never a silently accepted default.
	ReadFence(ctx context.Context, tenantID string) (domain.ObservedAuthFence, domain.TrustedAuthEpoch, error)
	// ReadSnapshot returns the commit-intent and read grant snapshots
	// referenced by the fenced state digest, without re-asserting their
	// completeness or provenance.
	ReadSnapshot(ctx context.Context, tenantID string) (commitpolicy.Snapshot, policy.Snapshot, error)
}

// Authorizer evaluates commit-intent and inventory read authorization
// against the current fenced snapshot of each tenant. A snapshot whose
// generation or epoch is not current fails closed as unknown.
type Authorizer struct {
	facts Facts

	mu     sync.Mutex
	cached map[string]entry // tenant -> evaluator entry
}

type entry struct {
	fence  domain.ObservedAuthFence
	epoch  domain.TrustedAuthEpoch
	commit *commitpolicy.Evaluator
	read   *policy.Evaluator
}

// New assembles the decision chain over the injected facts. It performs
// no reads and starts no background refresh.
func New(facts Facts) (*Authorizer, error) {
	if facts == nil {
		return nil, controller.ErrAuthorizationUnknown
	}
	return &Authorizer{facts: facts, cached: map[string]entry{}}, nil
}

// AuthorizeCommit evaluates commit-intent authorization for the given actor
// and returns exactly the preconditions the commit store must check in its
// own transaction.
func (a *Authorizer) AuthorizeCommit(ctx context.Context, actorID, tenantID, resourceID string) (controller.CommitAuthorization, error) {
	e, err := a.entry(ctx, tenantID)
	if err != nil {
		return controller.CommitAuthorization{}, err
	}
	decision := e.commit.Evaluate(ctx, commitpolicy.Request{
		Tenant: tenantID, Actor: actorID, Resource: resourceID,
		Operation:       commitpolicy.OperationCommitIntent,
		SnapshotVersion: e.fence.Fence.Snapshot.PolicyVersion,
		SnapshotDigest:  e.fence.Fence.Snapshot.StateDigest,
		PolicyDigest:    e.fence.Fence.Snapshot.PolicyDigest,
	})
	switch decision {
	case commitpolicy.Allow:
		return decisionEvidence(e, controller.CommitIntentOperation, actorID, resourceID), nil
	case commitpolicy.Deny:
		return controller.CommitAuthorization{}, controller.ErrForbidden
	default:
		return controller.CommitAuthorization{}, controller.ErrAuthorizationUnknown
	}
}

// AuthorizeIntentRead evaluates the read authorization for the exact
// tenant/resource under the same fenced snapshot.
func (a *Authorizer) AuthorizeIntentRead(ctx context.Context, actorID, tenantID, resourceID string) (controller.CommitAuthorization, error) {
	e, err := a.entry(ctx, tenantID)
	if err != nil {
		return controller.CommitAuthorization{}, err
	}
	decision := e.read.Evaluate(ctx, policy.Request{
		Tenant: tenantID, Actor: actorID, Resource: resourceID,
		Operation:       policy.OperationInventoryRead,
		SnapshotVersion: e.fence.Fence.Snapshot.PolicyVersion,
		SnapshotDigest:  e.fence.Fence.Snapshot.StateDigest,
		PolicyDigest:    e.fence.Fence.Snapshot.PolicyDigest,
	})
	switch decision {
	case policy.Allow:
		return decisionEvidence(e, controller.IntentReadOperation, actorID, resourceID), nil
	case policy.Deny:
		return controller.CommitAuthorization{}, controller.ErrForbidden
	default:
		return controller.CommitAuthorization{}, controller.ErrAuthorizationUnknown
	}
}

// AuthorizeWorkRead evaluates the work record read authorization for the
// exact tenant/resource under the same fenced snapshot. The grant model is
// the same fenced read snapshot; only the decision evidence label differs.
func (a *Authorizer) AuthorizeWorkRead(ctx context.Context, actorID, tenantID, resourceID string) (controller.CommitAuthorization, error) {
	e, err := a.entry(ctx, tenantID)
	if err != nil {
		return controller.CommitAuthorization{}, err
	}
	decision := e.read.Evaluate(ctx, policy.Request{
		Tenant: tenantID, Actor: actorID, Resource: resourceID,
		Operation:       policy.OperationInventoryRead,
		SnapshotVersion: e.fence.Fence.Snapshot.PolicyVersion,
		SnapshotDigest:  e.fence.Fence.Snapshot.StateDigest,
		PolicyDigest:    e.fence.Fence.Snapshot.PolicyDigest,
	})
	switch decision {
	case policy.Allow:
		return decisionEvidence(e, controller.WorkReadOperation, actorID, resourceID), nil
	case policy.Deny:
		return controller.CommitAuthorization{}, controller.ErrForbidden
	default:
		return controller.CommitAuthorization{}, controller.ErrAuthorizationUnknown
	}
}

// AuthorizeRead evaluates inventory read authorization for the verified
// principal. The principal binding is the caller's boundary; this method
// only decides against the fenced snapshot.
func (a *Authorizer) AuthorizeRead(ctx context.Context, principal inventory.Principal, tenantID, resourceID string) (inventory.ReadDecision, error) {
	e, err := a.entry(ctx, tenantID)
	if err != nil {
		return inventory.ReadDecision(""), err
	}
	decision := e.read.Evaluate(ctx, policy.Request{
		Tenant: tenantID, Actor: principal.ID, Resource: resourceID,
		Operation:       policy.OperationInventoryRead,
		SnapshotVersion: e.fence.Fence.Snapshot.PolicyVersion,
		SnapshotDigest:  e.fence.Fence.Snapshot.StateDigest,
		PolicyDigest:    e.fence.Fence.Snapshot.PolicyDigest,
	})
	switch decision {
	case policy.Allow:
		return inventory.ReadAllow, nil
	case policy.Deny:
		return inventory.ReadDeny, nil
	default:
		return inventory.ReadUnknown, nil
	}
}

// entry returns the cached evaluator entry for the tenant when the stored
// fence and epoch still match the freshly read ones, and rebuilds it after
// a change. A cache rebuild is single-flight under a per-tenant mutex.
func (a *Authorizer) entry(ctx context.Context, tenantID string) (entry, error) {
	observed, epoch, err := a.facts.ReadFence(ctx, tenantID)
	if err != nil {
		return entry{}, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if old, ok := a.cached[tenantID]; ok && old.fence.Fence == observed.Fence && old.epoch == epoch {
		return old, nil
	}
	commitSnapshot, readSnapshot, err := a.facts.ReadSnapshot(ctx, tenantID)
	if err != nil {
		return entry{}, err
	}
	commit, err := commitpolicy.New(ctx, commitSnapshot, observed.Fence.Snapshot.PolicyDigest)
	if err != nil {
		return entry{}, err
	}
	read, err := policy.New(ctx, readSnapshot, observed.Fence.Snapshot.PolicyDigest)
	if err != nil {
		return entry{}, err
	}
	e := entry{fence: observed, epoch: epoch, commit: commit, read: read}
	a.cached[tenantID] = e
	return e, nil
}

// decisionEvidence labels a verified allow decision with the exact operation
// being authorized: the controller layer compares this label against the
// operation of its own use before the fence preconditions are checked.
func decisionEvidence(e entry, operation, actorID, resourceID string) controller.CommitAuthorization {
	return controller.CommitAuthorization{
		Fence: e.fence,
		Epoch: e.epoch,
		Decision: domain.AuthDecisionEvidence{
			TenantID: e.fence.Fence.TenantID, ActorID: actorID, ResourceID: resourceID,
			Operation: operation, AuthorityEpoch: e.fence.Fence.AuthorityEpoch,
			Generation: e.fence.Fence.Generation, Snapshot: e.fence.Fence.Snapshot,
			Verified: true, Allowed: true,
		},
	}
}
