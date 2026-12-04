// Package release implements an intent-only transport boundary. It does not
// provide production authentication, an authority, path validation or install.
package release

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"unicode/utf8"

	kerrors "github.com/go-kratos/kratos/v2/errors"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/controller"
	"switchyard/internal/service/inventory"
	"switchyard/internal/service/planerror"
)

type Service struct {
	auth   inventory.Authenticator
	commit *controller.CommitService
}

// New requires an authenticator and the existing scoped commit service.
// Wiring this service does not provide an independently trusted epoch.
func New(auth inventory.Authenticator, commit *controller.CommitService) (*Service, error) {
	if nilValue(auth) || commit == nil {
		return nil, fmt.Errorf("authenticator and commit service are required")
	}
	return &Service{auth: auth, commit: commit}, nil
}

func (s *Service) submit(ctx context.Context, in *v1.SubmitIntentRequest) (*v1.SubmitIntentResponse, error) {
	if ctx == nil || in == nil || len(in.ProtoReflect().GetUnknown()) != 0 || len(in.IntentJson) == 0 || len(in.IntentJson) > controller.MaxCommitIntentBytes {
		return nil, invalid()
	}
	for _, value := range []string{in.TenantId, in.ResourceId, in.RequestId, in.IdempotencyKey} {
		if len(value) > controller.MaxCommitIDBytes || !utf8.ValidString(value) || strings.TrimSpace(value) == "" {
			return nil, invalid()
		}
	}
	var precondition controller.Precondition
	var revision uint64
	switch p := in.Precondition.(type) {
	case *v1.SubmitIntentRequest_CreateIfAbsent:
		if p == nil || !p.CreateIfAbsent {
			return nil, invalid()
		}
		precondition = controller.CreateIfAbsent
	case *v1.SubmitIntentRequest_ExpectedRevision:
		if p == nil || p.ExpectedRevision == 0 {
			return nil, invalid()
		}
		precondition, revision = controller.UpdateRevision, p.ExpectedRevision
	default:
		return nil, invalid()
	}
	if s == nil || nilValue(s.auth) || s.commit == nil {
		return nil, unavailable("SERVICE_UNAVAILABLE")
	}
	if ctx.Err() != nil {
		return nil, unavailable("REQUEST_CANCELLED")
	}
	principal, err := s.auth.Authenticate(ctx)
	if ctx.Err() != nil {
		return nil, unavailable("REQUEST_CANCELLED")
	}
	if err != nil && principal != (inventory.Principal{}) {
		return nil, unavailable("AUTHENTICATION_UNAVAILABLE")
	}
	if onlyCause(err, inventory.ErrUnauthenticated) || (err == nil && strings.TrimSpace(principal.ID) == "") {
		return nil, kerrors.Unauthorized("UNAUTHENTICATED", "Authentication is required")
	}
	if err != nil {
		return nil, unavailable("AUTHENTICATION_UNAVAILABLE")
	}
	if len(principal.ID) > controller.MaxCommitIDBytes || !utf8.ValidString(principal.ID) {
		return nil, unavailable("AUTHENTICATION_UNAVAILABLE")
	}
	result, err := s.commit.Submit(ctx, controller.CommitRequest{
		TenantID: in.TenantId, ResourceID: in.ResourceId, ActorID: principal.ID, RequestID: in.RequestId,
		IdempotencyKey: in.IdempotencyKey, Precondition: precondition, ExpectedRevision: revision, Content: in.IntentJson, PlanHash: in.PlanHash,
	})
	if err != nil {
		switch {
		case onlyCause(err, controller.ErrInvalidRequest):
			return nil, invalid()
		case onlyCause(err, controller.ErrForbidden):
			return nil, kerrors.Forbidden("PERMISSION_DENIED", "Access is denied")
		case onlyCause(err, controller.ErrRevisionConflict):
			return nil, kerrors.Conflict("REVISION_CONFLICT", "Revision conflict")
		case onlyCause(err, controller.ErrIdempotencyConflict):
			return nil, kerrors.Conflict("IDEMPOTENCY_CONFLICT", "Idempotency key conflict")
		case onlyCause(err, controller.ErrPlanConflict):
			return nil, kerrors.Conflict("PLAN_CONFLICT", "A current compilation preview is required")
		case onlyCause(err, controller.ErrPlanRejected):
			return nil, planerror.Rejected(err)
		case onlyCause(err, controller.ErrAuthorizationChanged), onlyCause(err, controller.ErrAuthorizationUnknown):
			return nil, unavailable("AUTHORIZATION_UNAVAILABLE")
		default:
			controller.LogPublicationOutcomeUnknown(ctx, err)
			return nil, unavailable("OUTCOME_UNKNOWN")
		}
	}
	if result.Revision == 0 || len(result.WorkID) > controller.MaxCommitIDBytes || !utf8.ValidString(result.WorkID) || strings.TrimSpace(result.WorkID) == "" {
		controller.LogPublicationOutcomeUnknown(ctx, controller.PublicationOutcomeUnknown("authority-result", "the release service could not verify the committed Work reference"))
		return nil, unavailable("OUTCOME_UNKNOWN")
	}
	return &v1.SubmitIntentResponse{Revision: result.Revision, WorkId: result.WorkID}, nil
}

func invalid() error { return kerrors.BadRequest("INVALID_REQUEST", "Invalid intent submission") }
func unavailable(reason string) error {
	return kerrors.ServiceUnavailable(reason, "Submission unavailable; if the outcome is unknown, retry with the same idempotency key and request")
}

func onlyCause(err, target error) bool {
	for depth := 0; err != nil && depth < 32; depth++ {
		if err == target {
			return true
		}
		if multiple, ok := err.(interface{ Unwrap() []error }); ok {
			causes := multiple.Unwrap()
			if len(causes) != 1 {
				return false
			}
			err = causes[0]
			continue
		}
		if one, ok := err.(interface{ Unwrap() error }); ok {
			err = one.Unwrap()
			continue
		}
		return false
	}
	return false
}

func nilValue(v any) bool {
	if v == nil {
		return true
	}
	value := reflect.ValueOf(v)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return value.IsNil()
	}
	return false
}
