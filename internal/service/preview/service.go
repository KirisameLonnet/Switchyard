// Package preview exposes the authorized, bounded policy comparison.
package preview

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"reflect"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	kerrors "github.com/go-kratos/kratos/v2/errors"
	"google.golang.org/protobuf/proto"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/inventory"
	"switchyard/internal/service/planerror"
)

const maxConcurrent = 8
const MaxResponseBytes = 8 << 20

// Query must authorize and revalidate the exact baseline and actor before
// returning; an error must carry a zero result. It must not mutate data while
// this service reads the result or candidate.
type Query interface {
	Preview(context.Context, controller.PreviewIntentRequest) (controller.PreviewIntentResult, error)
}

type Service struct {
	auth  inventory.Authenticator
	query Query
	slots chan struct{}
}

// New assembles supplied boundaries, without enabling a production service.
func New(auth inventory.Authenticator, query Query) (*Service, error) {
	if nilValue(auth) || nilValue(query) {
		return nil, fmt.Errorf("authenticator and preview query are required")
	}
	return &Service{auth: auth, query: query, slots: make(chan struct{}, maxConcurrent)}, nil
}

func (s *Service) preview(ctx context.Context, in *v1.PreviewIntentRequest) (*v1.PreviewIntentResponse, error) {
	scope := previewLogScope(in, "")
	if ctx == nil || in == nil || len(in.ProtoReflect().GetUnknown()) != 0 || !validID(in.TenantId) || !validID(in.ResourceId) ||
		(in.ExpectedRevision == 0) != in.CreateIfAbsent || len(in.Candidate) == 0 || len(in.Candidate) > controller.MaxCommitIntentBytes {
		logPreviewRejection(ctx, "INVALID_REQUEST", "invalid-request", scope, "")
		return nil, invalid()
	}
	if s == nil || nilValue(s.auth) || nilValue(s.query) || s.slots == nil || ctx.Err() != nil {
		logPreviewRejection(ctx, "PREVIEW_UNAVAILABLE", "service-unavailable", scope, "")
		return nil, unavailable()
	}
	principal, err := s.auth.Authenticate(ctx)
	if ctx.Err() != nil || (err != nil && principal != (inventory.Principal{})) {
		logPreviewRejection(ctx, "PREVIEW_UNAVAILABLE", "auth-unavailable", scope, "")
		return nil, unavailable()
	}
	if onlyCause(err, inventory.ErrUnauthenticated) || (err == nil && strings.TrimSpace(principal.ID) == "") {
		logPreviewRejection(ctx, "UNAUTHENTICATED", "unauthenticated", scope, "")
		return nil, kerrors.Unauthorized("UNAUTHENTICATED", "Authentication is required")
	}
	if err != nil || !validID(principal.ID) {
		logPreviewRejection(ctx, "PREVIEW_UNAVAILABLE", "auth-failed", scope, "")
		return nil, unavailable()
	}
	select {
	case s.slots <- struct{}{}:
	default:
		logPreviewRejection(ctx, "PREVIEW_UNAVAILABLE", "slot-exhausted", scope, "")
		return nil, unavailable()
	}
	defer func() { <-s.slots }()
	if ctx.Err() != nil {
		logPreviewRejection(ctx, "PREVIEW_UNAVAILABLE", "context-canceled", scope, "")
		return nil, unavailable()
	}
	candidate := append([]byte(nil), in.Candidate...)
	sha := sha256.Sum256(candidate)
	expectedDigest := hex.EncodeToString(sha[:])
	result, err := s.query.Preview(ctx, controller.PreviewIntentRequest{TenantID: in.TenantId, ResourceID: in.ResourceId, ActorID: principal.ID,
		ExpectedRevision: in.ExpectedRevision, ExpectedInputGeneration: in.ExpectedInputGeneration, CreateIfAbsent: in.CreateIfAbsent, Candidate: candidate})
	if ctx.Err() != nil || (err != nil && !reflect.DeepEqual(result, controller.PreviewIntentResult{})) {
		logPreviewRejection(ctx, "PREVIEW_UNAVAILABLE", "query-unavailable", scope, "")
		return nil, unavailable()
	}
	if sha256.Sum256(candidate) != sha {
		logPreviewRejection(ctx, "PREVIEW_UNAVAILABLE", "candidate-mutated", scope, "")
		return nil, unavailable()
	}
	if onlyCause(err, controller.ErrInvalidRequest) {
		logPreviewRejection(ctx, "INVALID_REQUEST", "invalid-request", scope, "")
		return nil, invalid()
	}
	if onlyCause(err, controller.ErrForbidden) {
		logPreviewRejection(ctx, "PERMISSION_DENIED", "forbidden", scope, "")
		return nil, kerrors.Forbidden("PERMISSION_DENIED", "Access is denied")
	}
	if onlyCause(err, controller.ErrIntentNotFound) {
		logPreviewRejection(ctx, "INTENT_NOT_FOUND", "intent-not-found", scope, "")
		return nil, kerrors.NotFound("INTENT_NOT_FOUND", "Intent was not found")
	}
	if onlyCause(err, controller.ErrRevisionConflict) {
		logPreviewRejection(ctx, "REVISION_CONFLICT", "revision-conflict", scope, "")
		return nil, kerrors.Conflict("REVISION_CONFLICT", "Revision conflict")
	}
	if onlyCause(err, controller.ErrPlanConflict) {
		logPreviewRejection(ctx, "PLAN_CONFLICT", "plan-conflict", scope, "")
		return nil, kerrors.Conflict("PLAN_CONFLICT", "This resource requires registered compilation inputs")
	}
	if onlyCause(err, controller.ErrPlanRejected) {
		reason := "plan-rejected"
		rejectScope := scope
		if diagnostic, ok := controller.CompilationRejectionDiagnostic(err); ok {
			if diagnostic.Code != "" {
				reason = diagnostic.Code
			}
			if diagnostic.NodeID != "" {
				rejectScope = previewLogScope(in, diagnostic.NodeID)
			}
		}
		logPreviewRejection(ctx, "PLAN_REJECTED", reason, rejectScope, "")
		return nil, planerror.Rejected(err)
	}
	if err != nil {
		logPreviewRejection(ctx, "PREVIEW_UNAVAILABLE", "query-failed", scope, "")
		return nil, unavailable()
	}
	diff := result.Difference
	if result.PlanHash != "" && !validDigest(result.PlanHash) {
		return nil, unavailable()
	}
	if in.CreateIfAbsent {
		if result.BaselineRevision != 0 || result.BaselineDigest != "" || result.CandidateDigest != expectedDigest ||
			result.PlanHash == "" && !domain.IsManagedPolicyPackageID(in.ResourceId) || !reflect.DeepEqual(diff, compiler.ResolvedRuleDiff{}) {
			return nil, unavailable()
		}
		return &v1.PreviewIntentResponse{TenantId: in.TenantId, ResourceId: in.ResourceId,
			CandidateDigest: result.CandidateDigest, PlanHash: result.PlanHash}, nil
	}
	if result.BaselineRevision != in.ExpectedRevision || result.CandidateDigest != expectedDigest || !validDigest(result.BaselineDigest) || diff.TenantID != in.TenantId || diff.Baseline.Kind != domain.SnapshotIntent || diff.Candidate.Kind != domain.SnapshotIntent || diff.Baseline.Version != strconv.FormatUint(result.BaselineRevision, 10) || diff.Candidate.Version != "candidate" || diff.Baseline.Digest != result.BaselineDigest || diff.Candidate.Digest != result.CandidateDigest {
		return nil, unavailable()
	}
	if !withinBudget(diff, MaxResponseBytes) {
		logPreviewRejection(ctx, "PREVIEW_UNAVAILABLE", "response-budget-exceeded", scope, "")
		return nil, unavailable()
	}
	output, err := mapResult(in.TenantId, in.ResourceId, result)
	if err != nil || ctx.Err() != nil {
		return nil, unavailable()
	}
	output.PlanHash = result.PlanHash
	if proto.Size(output) > MaxResponseBytes {
		logPreviewRejection(ctx, "PREVIEW_UNAVAILABLE", "response-size-exceeded", scope, "")
		return nil, unavailable()
	}
	return output, nil
}

func validID(value string) bool {
	return value != "" && len(value) <= controller.MaxCommitIDBytes && utf8.ValidString(value) && strings.TrimSpace(value) == value && !strings.ContainsFunc(value, unicode.IsControl)
}
func validDigest(value string) bool {
	if len(value) != 64 || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}
func invalid() error {
	return kerrors.BadRequest("INVALID_REQUEST", "A valid preview request is required")
}
func unavailable() error {
	return kerrors.ServiceUnavailable("PREVIEW_UNAVAILABLE", "Preview is unavailable")
}
func sanitizePreviewLogValue(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || !utf8.ValidString(value) || strings.ContainsFunc(value, unicode.IsControl) {
		return ""
	}
	if len(value) > 128 {
		return value[:128]
	}
	return value
}
func previewLogScope(in *v1.PreviewIntentRequest, nodeID string) string {
	if in == nil {
		return "unknown"
	}
	var parts []string
	if tenant := sanitizePreviewLogValue(in.TenantId); tenant != "" {
		parts = append(parts, "tenant="+tenant)
	}
	if resource := sanitizePreviewLogValue(in.ResourceId); resource != "" {
		parts = append(parts, "resource="+resource)
	}
	if node := sanitizePreviewLogValue(nodeID); node != "" {
		parts = append(parts, "node="+node)
	}
	if len(parts) == 0 {
		return "unknown"
	}
	return strings.Join(parts, "/")
}
func logPreviewRejection(ctx context.Context, code, reason, scope, operationID string) {
	if ctx == nil {
		ctx = context.Background()
	}
	slog.WarnContext(ctx, "intent preview rejected",
		"code", code,
		"reason", reason,
		"scope", scope,
		"operationId", sanitizePreviewLogValue(operationID),
	)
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
