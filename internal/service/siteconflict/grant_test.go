package siteconflict

import (
	"strings"

	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

// allowedGrant is the evidence an authorizer returns for an allowed commit on
// an active fence, shaped so that controller.AuthorizeFenceUse accepts it.
func allowedGrant(actor, tenant, resource string) controller.CommitAuthorization {
	snapshot := domain.AuthSnapshot{PGRevision: 7, StateDigest: strings.Repeat("a", 64), PolicyVersion: "v1", PolicyDigest: strings.Repeat("b", 64)}
	return controller.CommitAuthorization{
		Fence: domain.ObservedAuthFence{Revision: 3, Fence: domain.AuthFence{TenantID: tenant, AuthorityEpoch: "epoch-1", Generation: 1,
			Phase: domain.AuthFenceActive, Snapshot: snapshot}},
		Epoch: domain.TrustedAuthEpoch{TenantID: tenant, Epoch: "epoch-1", Revision: 3},
		Decision: domain.AuthDecisionEvidence{TenantID: tenant, ActorID: actor, ResourceID: resource, Operation: controller.CommitIntentOperation,
			AuthorityEpoch: "epoch-1", Generation: 1, Snapshot: snapshot, Verified: true, Allowed: true},
	}
}
