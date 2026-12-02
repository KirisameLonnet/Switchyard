// Package currentintent provides an authenticated, scoped current-intent
// transport boundary. It does not establish production authorization or a
// recovery-safe authority and does not install or validate a network plan.
package currentintent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"reflect"
	"strings"
	"unicode"
	"unicode/utf8"

	kerrors "github.com/go-kratos/kratos/v2/errors"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/controller"
	"switchyard/internal/service/inventory"
)

// Query must authenticate its authority and authorize the actor for the exact
// scope before any result or absence is returned, with an atomic active
// authorization fence. Errors must carry a zero record. Content must not be
// concurrently modified by the query or other parties.
type Query interface {
	Get(context.Context, controller.CurrentIntentRequest) (controller.CurrentIntentRecord, error)
}

type Service struct {
	auth  inventory.Authenticator
	query Query
}

// New assembles supplied boundaries only; no listener, real authentication,
// storage or independent recovery authority is configured automatically.
func New(auth inventory.Authenticator, query Query) (*Service, error) {
	if nilValue(auth) || nilValue(query) {
		return nil, fmt.Errorf("authenticator and current intent query are required")
	}
	return &Service{auth: auth, query: query}, nil
}

func (s *Service) get(ctx context.Context, in *v1.GetCurrentIntentRequest) (*v1.GetCurrentIntentResponse, error) {
	if ctx == nil || in == nil || len(in.ProtoReflect().GetUnknown()) != 0 || !validID(in.TenantId) || !validID(in.ResourceId) ||
		in.Revision != nil && in.GetRevision() == 0 {
		return nil, invalid()
	}
	if s == nil || nilValue(s.auth) || nilValue(s.query) || ctx.Err() != nil {
		return nil, unavailable()
	}
	principal, err := s.auth.Authenticate(ctx)
	if ctx.Err() != nil || (err != nil && principal != (inventory.Principal{})) {
		return nil, unavailable()
	}
	if onlyCause(err, inventory.ErrUnauthenticated) || (err == nil && strings.TrimSpace(principal.ID) == "") {
		return nil, kerrors.Unauthorized("UNAUTHENTICATED", "Authentication is required")
	}
	if err != nil || !validID(principal.ID) {
		return nil, unavailable()
	}
	row, err := s.query.Get(ctx, controller.CurrentIntentRequest{TenantID: in.TenantId, ResourceID: in.ResourceId, ActorID: principal.ID, Revision: in.GetRevision()})
	if ctx.Err() != nil || (err != nil && !zeroRecord(row)) {
		return nil, unavailable()
	}
	if onlyCause(err, controller.ErrForbidden) {
		return nil, kerrors.Forbidden("PERMISSION_DENIED", "Access is denied")
	}
	if onlyCause(err, controller.ErrIntentNotFound) {
		return nil, kerrors.NotFound("INTENT_NOT_FOUND", "Intent was not found")
	}
	if err != nil || row.TenantID != in.TenantId || row.ResourceID != in.ResourceId || row.Revision == 0 ||
		in.Revision != nil && row.Revision != in.GetRevision() || len(row.Content) == 0 || len(row.Content) > controller.MaxCommitIntentBytes {
		return nil, unavailable()
	}
	content := append([]byte(nil), row.Content...)
	digest := sha256.Sum256(content)
	if row.Digest != hex.EncodeToString(digest[:]) || ctx.Err() != nil {
		return nil, unavailable()
	}
	return &v1.GetCurrentIntentResponse{TenantId: row.TenantID, ResourceId: row.ResourceID, Revision: row.Revision, Sha256: row.Digest, IntentJson: content}, nil
}

func zeroRecord(row controller.CurrentIntentRecord) bool {
	return row.TenantID == "" && row.ResourceID == "" && row.Revision == 0 && row.Digest == "" && row.Content == nil
}

func invalid() error {
	return kerrors.BadRequest("INVALID_REQUEST", "A valid current intent query is required")
}
func unavailable() error {
	return kerrors.ServiceUnavailable("INTENT_UNAVAILABLE", "Current intent is unavailable")
}
func validID(value string) bool {
	return value != "" && len(value) <= controller.MaxCommitIDBytes && utf8.ValidString(value) && strings.TrimSpace(value) == value && !strings.ContainsFunc(value, unicode.IsControl)
}
func nilValue(value any) bool {
	if value == nil {
		return true
	}
	v := reflect.ValueOf(value)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	default:
		return false
	}
}
func onlyCause(err, target error) bool {
	for depth := 0; err != nil && depth < 32; depth++ {
		if err == target {
			return true
		}
		if joined, ok := err.(interface{ Unwrap() []error }); ok {
			causes := joined.Unwrap()
			if len(causes) != 1 {
				return false
			}
			err = causes[0]
			continue
		}
		if wrapped, ok := err.(interface{ Unwrap() error }); ok {
			err = wrapped.Unwrap()
			continue
		}
		return false
	}
	return false
}
