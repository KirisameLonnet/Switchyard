package controller

import (
	"context"
	"encoding/hex"
	"errors"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

type AuditAttemptRecorder interface {
	RecordAuditAttempt(context.Context, domain.AuditEvent) error
}

type commitAuditAuthorizer interface {
	AuthorizeCommitAudit(context.Context, string, string, string) (CommitAuthorization, error)
}

func (kind commitKind) auditMutation() domain.AuditMutation {
	switch kind {
	case commitRoleBinding:
		return domain.AuditRoleBinding
	case commitObjectLibrary:
		return domain.AuditObjectLibrary
	case commitEgressTarget:
		return domain.AuditEgressTarget
	default:
		return domain.AuditIntent
	}
}

func auditAuthorization(grant CommitAuthorization, use domain.AuthUseRequest, allowed bool) *domain.AuditAuthorization {
	decision := grant.Decision
	if decision.Allowed != allowed {
		return nil
	}
	// Reuse the exact scope and active-fence verification for a known denial.
	decision.Allowed = true
	if _, err := AuthorizeFenceUse(grant.Fence, grant.Epoch, use, decision); err != nil {
		return nil
	}
	return &domain.AuditAuthorization{
		AuthorityEpoch: decision.AuthorityEpoch, Generation: decision.Generation, Revision: decision.Snapshot.PGRevision,
		StateDigest: decision.Snapshot.StateDigest, PolicyVersion: decision.Snapshot.PolicyVersion, PolicyDigest: decision.Snapshot.PolicyDigest, Allowed: allowed,
	}
}

func AllowedAuditAuthorization(grant CommitAuthorization, use domain.AuthUseRequest) *domain.AuditAuthorization {
	return auditAuthorization(grant, use, true)
}

// PopulatePublicationAuditScope derives searchable identifiers from exactly
// the candidate being audited. Invalid drafts cannot invent a scoped target.
func PopulatePublicationAuditScope(event *domain.AuditEvent, content []byte) {
	switch event.Mutation {
	case domain.AuditIntent:
		if domain.ValidPolicyPackageScope(event.TenantID, event.ResourceID) {
			event.PolicyResourceID = event.ResourceID
		}
	case domain.AuditRoleBinding:
		binding, err := compiler.ParseRoleBindingIntent(event.TenantID, content)
		if err != nil || domain.RoleBindingResourceID(binding.Subject) != event.ResourceID {
			return
		}
		event.NodeID, event.SubjectID = binding.Subject.NodeID, binding.Subject.SubjectID
		if binding.Policy != nil {
			event.PolicyResourceID = binding.Policy.ResourceID
		}
	}
}

func recordAuditAttempt(ctx context.Context, recorder AuditAttemptRecorder, request AtomicCommit, mutation domain.AuditMutation, candidate string, failure error) error {
	result, fault := auditFailure(failure)
	event := domain.AuditEvent{
		TenantID: request.TenantID, ResourceID: request.ResourceID, ActorID: request.ActorID, RequestID: request.RequestID,
		RequestDigest: hex.EncodeToString(request.Digest[:]), Mutation: mutation, Result: result, Authorization: request.AuditAuthorization,
		BaselineRevision: &request.ExpectedRevision, CandidateDigest: candidate, PlanHash: request.PlanHash, Fault: &fault,
	}
	PopulatePublicationAuditScope(&event, request.Content)
	event.ID = domain.AuditAttemptID(event)
	// Release cancellation cannot erase an already observed result.
	recordCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	return recorder.RecordAuditAttempt(recordCtx, event)
}

func auditFailure(err error) (domain.AuditResult, domain.AuditFault) {
	if diagnostic, ok := CompilationRejectionDiagnostic(err); ok {
		return domain.AuditRejected, domain.AuditFault{Code: diagnostic.Code, Field: diagnostic.Field, NodeID: diagnostic.NodeID}
	}
	for _, known := range []struct {
		err  error
		code string
	}{
		{ErrForbidden, "permission-denied"},
		{ErrInvalidRequest, "invalid-request"},
		{ErrRevisionConflict, "revision-conflict"},
		{ErrIdempotencyConflict, "idempotency-conflict"},
		{ErrPlanRejected, "plan-rejected"},
		{ErrPlanConflict, "plan-conflict"},
	} {
		if onlyErrorCause(err, known.err) {
			return domain.AuditRejected, domain.AuditFault{Code: known.code}
		}
	}
	switch {
	case errors.Is(err, ErrAuthorizationUnknown):
		return domain.AuditUnknown, domain.AuditFault{Code: "authorization-unknown"}
	case errors.Is(err, ErrAuthorizationChanged):
		return domain.AuditUnknown, domain.AuditFault{Code: "authorization-changed"}
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return domain.AuditUnknown, domain.AuditFault{Code: "request-interrupted"}
	default:
		return domain.AuditUnknown, domain.AuditFault{Code: "outcome-unknown"}
	}
}
