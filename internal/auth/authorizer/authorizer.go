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
	// ReadSnapshot returns both grant snapshots while comparing the exact
	// fence and epoch revisions from ReadFence.
	ReadSnapshot(ctx context.Context, fence domain.AuthFencePreconditions) (commitpolicy.Snapshot, policy.Snapshot, error)
}

// Authorizer evaluates commit-intent and inventory read authorization
// against the current fenced snapshot of each tenant. A snapshot whose
// generation or epoch is not current fails closed as unknown.
type Authorizer struct {
	facts Facts

	mu     sync.RWMutex
	cached map[string]entry // tenant -> evaluator entry
}

type entry struct {
	fence        domain.ObservedAuthFence
	epoch        domain.TrustedAuthEpoch
	digests      snapshotDigests
	commit       *commitpolicy.Evaluator
	read         *policy.Evaluator
	readGrants   []policy.Grant
	commitGrants []commitpolicy.Grant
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
	return a.authorizeMutation(ctx, actorID, tenantID, resourceID, controller.CommitIntentOperation, false)
}

// AuthorizeCommitAudit retains the verified decision evidence on known denial.
func (a *Authorizer) AuthorizeCommitAudit(ctx context.Context, actorID, tenantID, resourceID string) (controller.CommitAuthorization, error) {
	return a.authorizeMutation(ctx, actorID, tenantID, resourceID, controller.CommitIntentOperation, true)
}

func (a *Authorizer) AuthorizeInterfaceConfirmation(ctx context.Context, actorID string, ref domain.InventoryInterfaceReference) (controller.CommitAuthorization, error) {
	if !ref.Valid() {
		return controller.CommitAuthorization{}, controller.ErrInvalidRequest
	}
	return a.authorizeMutation(ctx, actorID, ref.Scope.TenantID, ref.Scope.NodeID, domain.AuthOperationInventoryConfirm, false)
}

func (a *Authorizer) AuthorizeClientRegistration(ctx context.Context, actorID string, request domain.RegisterInventoryClient) (controller.CommitAuthorization, error) {
	if !request.Valid() {
		return controller.CommitAuthorization{}, controller.ErrInvalidRequest
	}
	return a.authorizeMutation(ctx, actorID, request.Scope.TenantID, request.Scope.NodeID, domain.AuthOperationInventoryRegisterClient, false)
}

func (a *Authorizer) AuthorizeNodeEnrollment(ctx context.Context, actorID, tenantID string) (controller.CommitAuthorization, error) {
	return a.authorizeMutation(ctx, actorID, tenantID, tenantID, domain.AuthOperationNodeEnrollment, false)
}

func (a *Authorizer) AuthorizeTenantManage(ctx context.Context, actorID, tenantID string) (controller.CommitAuthorization, error) {
	return a.authorizeMutation(ctx, actorID, tenantID, tenantID, domain.AuthOperationTenantManage, false)
}

func (a *Authorizer) AuthorizeIngressSubjectAlias(ctx context.Context, actorID string, request domain.UpdateIngressSubjectAlias) (controller.CommitAuthorization, error) {
	if !request.Valid() {
		return controller.CommitAuthorization{}, controller.ErrInvalidRequest
	}
	return a.authorizeMutation(ctx, actorID, request.TenantID, request.NodeID, domain.AuthOperationInventoryRenameSubject, false)
}

func (a *Authorizer) authorizeMutation(ctx context.Context, actorID, tenantID, resourceID, operation string, audit bool) (controller.CommitAuthorization, error) {
	e, err := a.entry(ctx, tenantID)
	if err != nil {
		return controller.CommitAuthorization{}, err
	}
	decision := e.commit.Evaluate(ctx, commitpolicy.Request{
		Tenant: tenantID, Actor: actorID, Resource: resourceID,
		Operation:       operation,
		SnapshotVersion: e.fence.Fence.Snapshot.PolicyVersion,
		SnapshotDigest:  e.digests.commit,
		PolicyDigest:    e.commit.PolicyDigest(),
	})
	switch decision {
	case commitpolicy.Allow:
		return decisionEvidence(e, operation, actorID, resourceID), nil
	case commitpolicy.Deny:
		if !audit {
			return controller.CommitAuthorization{}, controller.ErrForbidden
		}
		evidence := decisionEvidence(e, operation, actorID, resourceID)
		evidence.Decision.Allowed = false
		return evidence, controller.ErrForbidden
	default:
		return controller.CommitAuthorization{}, controller.ErrAuthorizationUnknown
	}
}

// AuthorizeIntentRead evaluates the read authorization for the exact
// tenant/resource under the same fenced snapshot.
func (a *Authorizer) AuthorizeIntentRead(ctx context.Context, actorID, tenantID, resourceID string) (controller.CommitAuthorization, error) {
	return a.authorizeFencedRead(ctx, actorID, tenantID, resourceID, controller.IntentReadOperation)
}

// AuthorizeWorkRead evaluates the work record read authorization for the
// exact tenant/resource under the same fenced snapshot.
func (a *Authorizer) AuthorizeWorkRead(ctx context.Context, actorID, tenantID, resourceID string) (controller.CommitAuthorization, error) {
	return a.authorizeFencedRead(ctx, actorID, tenantID, resourceID, controller.WorkReadOperation)
}

func (a *Authorizer) AuthorizeWorkArtifactRead(ctx context.Context, actorID, tenantID, resourceID string) (controller.CommitAuthorization, error) {
	return a.authorizeFencedRead(ctx, actorID, tenantID, resourceID, controller.WorkArtifactReadOperation)
}

func (a *Authorizer) AuthorizeWorkList(ctx context.Context, actorID, tenantID, resourceID string) (controller.CommitAuthorization, error) {
	return a.authorizeFencedRead(ctx, actorID, tenantID, resourceID, controller.WorkListOperation)
}

func (a *Authorizer) AuthorizeAudit(ctx context.Context, use domain.AuthUseRequest) (controller.CommitAuthorization, error) {
	if use.Operation != domain.AuthOperationAuditList && use.Operation != domain.AuthOperationAuditGet {
		return controller.CommitAuthorization{}, controller.ErrForbidden
	}
	return a.authorizeFencedRead(ctx, use.ActorID, use.TenantID, use.ResourceID, use.Operation)
}

// AuthorizeSubjectRead produces the exact fence evidence for an inventory read.
func (a *Authorizer) AuthorizeSubjectRead(ctx context.Context, actorID, tenantID, subjectID string) (controller.CommitAuthorization, error) {
	return a.authorizeFencedRead(ctx, actorID, tenantID, subjectID, domain.AuthOperationInventoryRead)
}

// The new read is an exact node grant, separate from subject or intent access.
func (a *Authorizer) AuthorizeInventoryObservationRead(ctx context.Context, actorID, tenantID, nodeID string) (controller.CommitAuthorization, error) {
	return a.authorizeFencedRead(ctx, actorID, tenantID, nodeID, domain.AuthOperationInventoryObservationRead)
}

func (a *Authorizer) AuthorizeInventoryCatalog(ctx context.Context, actor string, query domain.InventoryCatalogQuery) (controller.CommitAuthorization, error) {
	if !query.Valid() {
		return controller.CommitAuthorization{}, controller.ErrInvalidRequest
	}
	return a.authorizeFencedRead(ctx, actor, query.TenantID, query.AuthorizationResource(), query.Operation())
}

func (a *Authorizer) authorizeFencedRead(ctx context.Context, actorID, tenantID, resourceID, operation string) (controller.CommitAuthorization, error) {
	e, err := a.entry(ctx, tenantID)
	if err != nil {
		return controller.CommitAuthorization{}, err
	}
	switch e.evaluateRead(ctx, actorID, tenantID, resourceID, operation) {
	case policy.Allow:
		return decisionEvidence(e, operation, actorID, resourceID), nil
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
	switch e.evaluateRead(ctx, principal.ID, tenantID, resourceID, policy.OperationInventoryRead) {
	case policy.Allow:
		return inventory.ReadAllow, nil
	case policy.Deny:
		return inventory.ReadDeny, nil
	default:
		return inventory.ReadUnknown, nil
	}
}

func (e entry) evaluateRead(ctx context.Context, actorID, tenantID, resourceID, operation string) policy.Decision {
	return e.read.Evaluate(ctx, policy.Request{
		Tenant: tenantID, Actor: actorID, Resource: resourceID, Operation: operation,
		SnapshotVersion: e.fence.Fence.Snapshot.PolicyVersion,
		SnapshotDigest:  e.digests.read,
		PolicyDigest:    policy.PolicyDigest(),
	})
}

// entry returns the cached evaluator entry for the tenant when the stored
// fence and epoch still match the freshly read ones, and rebuilds it after
// a change.
func (a *Authorizer) entry(ctx context.Context, tenantID string) (entry, error) {
	observed, epoch, err := a.facts.ReadFence(ctx, tenantID)
	if err != nil || observed.Fence.TenantID != tenantID {
		return entry{}, controller.ErrAuthorizationUnknown
	}
	preconditions, err := controller.CheckActiveAuthFence(observed, epoch)
	if err != nil {
		return entry{}, controller.ErrAuthorizationUnknown
	}
	a.mu.RLock()
	old, ok := a.cached[tenantID]
	a.mu.RUnlock()
	if ok && old.fence == observed && old.epoch == epoch {
		return old, nil
	}
	commitSnapshot, readSnapshot, err := a.facts.ReadSnapshot(ctx, preconditions)
	if err != nil || commitSnapshot.Tenant != tenantID || readSnapshot.Tenant != tenantID {
		return entry{}, controller.ErrAuthorizationUnknown
	}
	descriptor, digests, err := describeSnapshot(observed.Fence.Snapshot.PGRevision, commitSnapshot, readSnapshot)
	if err != nil || descriptor != observed.Fence.Snapshot {
		return entry{}, controller.ErrAuthorizationUnknown
	}
	commit, err := commitpolicy.New(ctx, commitSnapshot, digests.commit)
	if err != nil {
		return entry{}, controller.ErrAuthorizationUnknown
	}
	read, err := policy.New(ctx, readSnapshot, digests.read)
	if err != nil {
		return entry{}, controller.ErrAuthorizationUnknown
	}
	e := entry{fence: observed, epoch: epoch, digests: digests, commit: commit, read: read,
		readGrants: append([]policy.Grant(nil), readSnapshot.Grants...), commitGrants: append([]commitpolicy.Grant(nil), commitSnapshot.Grants...)}
	a.mu.Lock()
	a.cached[tenantID] = e
	a.mu.Unlock()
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
