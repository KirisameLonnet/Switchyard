// Package inventory implements a single read-only inventory service method.
// It defines integration boundaries; it does not implement OIDC, OPA, etcd,
// credential verification or immediate authorization revocation.
package inventory

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"

	kerrors "github.com/go-kratos/kratos/v2/errors"

	v1 "switchyard/api/switchyard/v1"
)

// ErrUnauthenticated means the authenticator found no valid principal.
// Other authenticator errors mean identity verification was unavailable.
var ErrUnauthenticated = errors.New("no authenticated principal")

// ErrSubjectNotFound must only be returned by a scoped reader when no subject
// exists for the exact tenant and subject IDs.
var ErrSubjectNotFound = errors.New("subject not found")

// Principal is supplied by an externally authenticated context. It is not a
// credential and must not be derived from the caller's request fields.
type Principal struct{ ID string }

type Authenticator interface {
	Authenticate(context.Context) (Principal, error)
}

type ReadDecision string

const (
	ReadAllow   ReadDecision = "allow"
	ReadDeny    ReadDecision = "deny"
	ReadUnknown ReadDecision = "unknown"
)

// Authorizer must evaluate access to this tenant and subject for the verified
// principal. A non-allow result or error never grants access.
type Authorizer interface {
	AuthorizeRead(context.Context, Principal, string, string) (ReadDecision, error)
}

type ManagementState string

const (
	Unmanaged ManagementState = "unmanaged"
	Managed   ManagementState = "managed"
)

// SubjectRecord is a reader-owned snapshot. Alias is independently managed.
type SubjectRecord struct {
	TenantID       string
	NodeID         string
	IngressPointID string
	SubjectID      string
	Alias          *string
	State          ManagementState
}

// SubjectReader must constrain its read by both tenantID and subjectID. The
// service additionally checks returned identifiers before returning a record.
type SubjectReader interface {
	GetSubject(context.Context, string, string) (*SubjectRecord, error)
}

type Service struct {
	authenticator Authenticator
	authorizer    Authorizer
	reader        SubjectReader
}

// New requires all boundaries to be provided; there is no anonymous, allow
// all, in-memory or production implementation installed by default.
func New(authenticator Authenticator, authorizer Authorizer, reader SubjectReader) (*Service, error) {
	if isNil(authenticator) || isNil(authorizer) || isNil(reader) {
		return nil, fmt.Errorf("inventory service requires authenticator, authorizer and subject reader")
	}
	return &Service{authenticator: authenticator, authorizer: authorizer, reader: reader}, nil
}

// getIngressSubject validates and authorizes before reading, then checks the
// returned scope. Revocation during a request and atomic cross-system reads are
// not guaranteed by this handler; its adapters must define those boundaries.
func (s *Service) getIngressSubject(ctx context.Context, req *v1.GetIngressSubjectRequest) (*v1.GetIngressSubjectResponse, error) {
	if ctx == nil || req == nil || strings.TrimSpace(req.GetTenantId()) == "" || strings.TrimSpace(req.GetSubjectId()) == "" || len(req.ProtoReflect().GetUnknown()) != 0 {
		return nil, kerrors.BadRequest("INVALID_REQUEST", "A valid tenant and subject are required")
	}
	if !validTransportQuery(ctx, req) {
		return nil, kerrors.BadRequest("INVALID_REQUEST", "A valid tenant and subject are required")
	}
	// The zero value and a nil receiver must also fail closed rather than
	// panicking or bypassing the constructor's dependency checks.
	if s == nil || isNil(s.authenticator) || isNil(s.authorizer) || isNil(s.reader) {
		return nil, kerrors.ServiceUnavailable("INVENTORY_NOT_CONFIGURED", "Inventory service is unavailable")
	}
	if err := contextFailure(ctx); err != nil {
		return nil, err
	}
	principal, err := s.authenticator.Authenticate(ctx)
	if cancelled := contextFailure(ctx); cancelled != nil {
		return nil, cancelled
	}
	if onlySentinel(err, ErrUnauthenticated) || (err == nil && strings.TrimSpace(principal.ID) == "") {
		return nil, kerrors.Unauthorized("UNAUTHENTICATED", "Authentication is required")
	}
	if err != nil {
		return nil, kerrors.ServiceUnavailable("AUTHENTICATION_UNAVAILABLE", "Authentication is unavailable")
	}
	decision, err := s.authorizer.AuthorizeRead(ctx, principal, req.GetTenantId(), req.GetSubjectId())
	if cancelled := contextFailure(ctx); cancelled != nil {
		return nil, cancelled
	}
	if err != nil {
		return nil, kerrors.ServiceUnavailable("AUTHORIZATION_UNAVAILABLE", "Authorization is unavailable")
	}
	switch decision {
	case ReadDeny:
		return nil, kerrors.Forbidden("PERMISSION_DENIED", "Access is denied")
	case ReadAllow:
	default:
		return nil, kerrors.ServiceUnavailable("AUTHORIZATION_UNAVAILABLE", "Authorization is unavailable")
	}
	row, err := s.reader.GetSubject(ctx, req.GetTenantId(), req.GetSubjectId())
	if cancelled := contextFailure(ctx); cancelled != nil {
		return nil, cancelled
	}
	if onlySentinel(err, ErrSubjectNotFound) {
		return nil, kerrors.NotFound("SUBJECT_NOT_FOUND", "Subject was not found")
	}
	if err != nil {
		return nil, kerrors.ServiceUnavailable("INVENTORY_UNAVAILABLE", "Inventory is unavailable")
	}
	if row == nil || row.TenantID != req.GetTenantId() || row.SubjectID != req.GetSubjectId() || strings.TrimSpace(row.NodeID) == "" || strings.TrimSpace(row.IngressPointID) == "" {
		return nil, kerrors.InternalServer("INVENTORY_INCONSISTENT", "Inventory data is inconsistent")
	}
	var state v1.ManagementState
	switch row.State {
	case Unmanaged:
		state = v1.ManagementState_MANAGEMENT_STATE_UNMANAGED
	case Managed:
		state = v1.ManagementState_MANAGEMENT_STATE_MANAGED
	default:
		return nil, kerrors.InternalServer("INVENTORY_INCONSISTENT", "Inventory data is inconsistent")
	}
	var alias *string
	if row.Alias != nil {
		value := *row.Alias
		alias = &value
	}
	return &v1.GetIngressSubjectResponse{Subject: &v1.IngressSubject{
		TenantId: row.TenantID, NodeId: row.NodeID, IngressPointId: row.IngressPointID,
		SubjectId: row.SubjectID, Alias: alias, ManagementState: state,
	}}, nil
}

// onlySentinel accepts a sentinel or a chain of single-error wrappers. A
// multi-cause error may also contain a dependency failure and must not be
// downgraded to an apparently definitive authentication/not-found result.
func onlySentinel(err, target error) bool {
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
		wrapped, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = wrapped.Unwrap()
	}
	return false
}

func contextFailure(ctx context.Context) error {
	switch ctx.Err() {
	case context.Canceled:
		return kerrors.ClientClosed("REQUEST_CANCELLED", "Request was cancelled")
	case context.DeadlineExceeded:
		return kerrors.GatewayTimeout("DEADLINE_EXCEEDED", "Request deadline was exceeded")
	default:
		return nil
	}
}

func isNil(value any) bool {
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
