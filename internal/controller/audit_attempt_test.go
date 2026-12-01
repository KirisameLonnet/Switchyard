package controller

import (
	"context"
	"errors"
	"testing"

	"switchyard/internal/domain"
)

type auditRecorderFunc func(context.Context, domain.AuditEvent) error

func (record auditRecorderFunc) RecordAuditAttempt(ctx context.Context, event domain.AuditEvent) error {
	return record(ctx, event)
}

func TestAuditUnknownAfterLostPublicationResponse(t *testing.T) {
	authority := newMemoryAuthority()
	authority.loseResponse = true
	ctx := t.Context()
	var event domain.AuditEvent
	var attempts int
	service, err := NewAuditedCommitService(authority, allow(), auditRecorderFunc(func(ctx context.Context, observed domain.AuditEvent) error {
		if ctx.Err() != nil {
			t.Fatal(ctx.Err())
		}
		event = observed
		attempts++
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	req := request("lost-audit-response")
	if result, err := service.Submit(ctx, req); !errors.Is(err, ErrOutcomeUnknown) || result != (CommitResult{}) {
		t.Fatalf("expected uncertain result, got %+v, %v", result, err)
	}
	if !event.Valid() || event.Result != domain.AuditUnknown || event.Authorization == nil || !event.Authorization.Allowed ||
		event.ActorID != req.ActorID || event.RequestID != req.RequestID || event.WorkID != "" || event.Revision != 0 ||
		event.Fault.Code != "outcome-unknown" {
		t.Fatalf("attempt lost observed provenance or invented success: %+v", event)
	}
	if result, err := service.Submit(ctx, req); err != nil || result.Revision != 1 || attempts != 1 || authority.writes != 1 {
		t.Fatalf("exact replay did not recover original publication: %+v, %v", result, err)
	}
}
