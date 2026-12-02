// Package inventory exposes the authenticated inventory read protocol.
package inventory

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"unicode"
	"unicode/utf8"

	kerrors "github.com/go-kratos/kratos/v2/errors"

	v1 "switchyard/api/switchyard/v1"
)

// ErrUnauthenticated means the authenticator found no valid principal.
// Other authenticator errors mean identity verification was unavailable.
var ErrUnauthenticated = errors.New("no authenticated principal")

// ErrSubjectNotFound must only be returned by a scoped reader when no subject
// exists for the exact tenant and subject IDs.
var ErrSubjectNotFound = errors.New("subject not found")

var (
	ErrSubjectForbidden                = errors.New("subject read forbidden")
	ErrSubjectAuthorizationUnavailable = errors.New("subject read authorization unavailable")
)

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
	AliasRevision  uint64
	State          ManagementState
}

// SubjectReader must constrain its read by both tenantID and subjectID. The
// service additionally checks returned identifiers before returning a record.
type SubjectReader interface {
	GetSubject(context.Context, string, string) (*SubjectRecord, error)
}

// SubjectQuery authorizes the principal for the exact tenant and subject and
// checks that authorization is current in the transaction that reads the data.
type SubjectQuery interface {
	ReadSubject(context.Context, Principal, string, string) (*SubjectRecord, error)
}

type Service struct {
	authenticator Authenticator
	query         SubjectQuery
	observations  ObservationQuery
	catalog       CatalogQuery
	confirmer     InterfaceConfirmer
}

// New preserves the separate decision and read boundaries for existing callers.
// Use NewFenced when the production storage read must pin its authorization.
func New(authenticator Authenticator, authorizer Authorizer, reader SubjectReader) (*Service, error) {
	if isNil(authenticator) || isNil(authorizer) || isNil(reader) {
		return nil, fmt.Errorf("inventory service requires authenticator, authorizer and subject reader")
	}
	return NewFenced(authenticator, detachedSubjectQuery{authorizer: authorizer, reader: reader})
}

// NewFenced constructs the service with a query that owns the read fence.
func NewFenced(authenticator Authenticator, query SubjectQuery, observations ...ObservationQuery) (*Service, error) {
	if isNil(authenticator) || isNil(query) || len(observations) > 1 || len(observations) == 1 && isNil(observations[0]) {
		return nil, fmt.Errorf("inventory service requires authenticator and scoped subject query")
	}
	service := &Service{authenticator: authenticator, query: query}
	if len(observations) == 1 {
		service.observations = observations[0]
	}
	return service, nil
}

type detachedSubjectQuery struct {
	authorizer Authorizer
	reader     SubjectReader
}

func (q detachedSubjectQuery) ReadSubject(ctx context.Context, principal Principal, tenant, subject string) (*SubjectRecord, error) {
	decision, err := q.authorizer.AuthorizeRead(ctx, principal, tenant, subject)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, ErrSubjectAuthorizationUnavailable
	}
	switch decision {
	case ReadDeny:
		return nil, ErrSubjectForbidden
	case ReadAllow:
		row, err := q.reader.GetSubject(ctx, tenant, subject)
		if err != nil {
			return nil, err
		}
		return row, nil
	default:
		return nil, ErrSubjectAuthorizationUnavailable
	}
}

func (s *Service) configured() bool {
	return s != nil && !isNil(s.authenticator) && !isNil(s.query)
}

const maxSubjectIdentifierBytes = 1024

func validSubjectID(id string) bool {
	return len(id) != 0 && len(id) <= maxSubjectIdentifierBytes && utf8.ValidString(id) &&
		strings.TrimSpace(id) == id && strings.IndexFunc(id, unicode.IsControl) < 0
}

// getIngressSubject validates the request and returned scope around the query.
func (s *Service) getIngressSubject(ctx context.Context, req *v1.GetIngressSubjectRequest) (*v1.GetIngressSubjectResponse, error) {
	if ctx == nil || req == nil || !validSubjectID(req.GetTenantId()) || !validSubjectID(req.GetSubjectId()) || len(req.ProtoReflect().GetUnknown()) != 0 {
		return nil, kerrors.BadRequest("INVALID_REQUEST", "A valid tenant and subject are required")
	}
	if !validTransportQuery(ctx, req) {
		return nil, kerrors.BadRequest("INVALID_REQUEST", "A valid tenant and subject are required")
	}
	// The zero value and a nil receiver must also fail closed rather than
	// panicking or bypassing the constructor's dependency checks.
	if !s.configured() {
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
	row, err := s.query.ReadSubject(ctx, principal, req.GetTenantId(), req.GetSubjectId())
	if cancelled := contextFailure(ctx); cancelled != nil {
		return nil, cancelled
	}
	if row != nil && err != nil {
		return nil, kerrors.InternalServer("INVENTORY_INCONSISTENT", "Inventory data is inconsistent")
	}
	if onlySentinel(err, ErrSubjectForbidden) {
		return nil, kerrors.Forbidden("PERMISSION_DENIED", "Access is denied")
	}
	if onlySentinel(err, ErrSubjectAuthorizationUnavailable) {
		return nil, kerrors.ServiceUnavailable("AUTHORIZATION_UNAVAILABLE", "Authorization is unavailable")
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
		SubjectId: row.SubjectID, Alias: alias, AliasRevision: row.AliasRevision, ManagementState: state,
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
