// Package controller contains application logic behind the control API.
package controller

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"reflect"
	"strings"
	"unicode/utf8"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/observability"

	"go.opentelemetry.io/otel/trace"
)

var (
	ErrInvalidRequest       = errors.New("invalid commit request")
	ErrForbidden            = errors.New("commit not authorized")
	ErrAuthorizationUnknown = errors.New("commit authorization unknown")
	ErrAuthorizationChanged = errors.New("commit authorization changed")
	ErrRevisionConflict     = errors.New("expected revision conflict")
	ErrIdempotencyConflict  = errors.New("idempotency key conflict")
	ErrOutcomeUnknown       = errors.New("commit outcome unknown")
	ErrPlanRejected         = errors.New("candidate cannot compile with authoritative inputs")
	ErrPlanConflict         = errors.New("preview plan hash required or no longer current")
	ErrServiceNotConfigured = errors.New("commit service not configured")
)

// Precondition distinguishes creation from an update against a known revision.
type Precondition string

const (
	CreateIfAbsent Precondition = "create-if-absent"
	UpdateRevision Precondition = "update-revision"
)

// MaxCommitIntentBytes must not exceed the authority adapter's input limit.
const MaxCommitIntentBytes = 512 * 1024

// MaxCommitIDBytes limits every caller-provided identity or key independently.
const MaxCommitIDBytes = 1024

// CommitRequest is a proposed intent change, not an installation request.
// The caller must not mutate Content while Submit is reading it. RequestID is
// transport/audit metadata and may differ between retries with the same key.
type CommitRequest struct {
	TenantID         string
	ResourceID       string
	ActorID          string
	RequestID        string
	IdempotencyKey   string
	Precondition     Precondition
	ExpectedRevision uint64
	PlanHash         string
	Content          []byte
}

// CommitResult identifies the immutable version and its durable work item.
type CommitResult struct {
	Revision uint64
	WorkID   string
}

// CommitAuthorization contains the trusted inputs for one scoped allow
// decision. Verified is not a credential: the authorizer must authenticate the
// decision and establish that its snapshot and epoch are current.
type CommitAuthorization struct {
	Fence    domain.ObservedAuthFence
	Epoch    domain.TrustedAuthEpoch
	Decision domain.AuthDecisionEvidence
}

// Authorizer checks the authenticated actor's right to commit for the given
// tenant and resource against the exact authorization snapshot. Return
// ErrForbidden for a known denial and another error when unknown. The service
// checks all grant inputs and reauthorizes after a rejected fence.
type Authorizer interface {
	AuthorizeCommit(ctx context.Context, actorID, tenantID, resourceID string) (CommitAuthorization, error)
}

// CommitIntentOperation is the authorization action for this intent mutation.
const CommitIntentOperation = "commit-intent"

// AtomicCommit is passed only after authorization and server-side digesting.
// Digest covers actor, tenant, resource, precondition, revision and content;
// RequestID is excluded so a transport retry may carry a new request ID.
type AtomicCommit struct {
	TenantID                string
	ResourceID              string
	ActorID                 string
	RequestID               string
	IdempotencyKey          string
	Precondition            Precondition
	ExpectedRevision        uint64
	ExpectedInputGeneration uint64 // Preview only. Zero uses the current inputs.
	PlanHash                string
	AuthorizationFence      domain.AuthFencePreconditions
	AuditAuthorization      *domain.AuditAuthorization
	// These are set only after independent authorization of the exact
	// referenced policy and (for preview) current baseline. They are neither
	// request data nor credentials and do not change the replay digest.
	PolicyReadFence            domain.AuthFencePreconditions
	BaselineReadFence          domain.AuthFencePreconditions
	EgressInputReadFence       domain.AuthFencePreconditions
	EgressObservationReadFence domain.AuthFencePreconditions
	Digest                     [sha256.Size]byte
	Content                    []byte
}

// CommitStore must implement the operations against the network-intent
// authority. LookupReplay performs no writes and atomically checks the same
// active authorization fence before returning any result or conflict. It
// returns found=false and a zero result only when no key exists; a same-key,
// different-digest request returns ErrIdempotencyConflict. Read uncertainty,
// invalid authority records, or incomplete provenance return ErrOutcomeUnknown.
// LookupReplay does not compare expectedRevision and must not validate the
// current input schema, because already committed requests remain replayable.
//
// CommitIntent must implement the operation as one linearizable transaction in
// the network-intent authority. Before returning a replay or writing anything,
// it must atomically compare AuthorizationFence against the authoritative
// active tenant fence and independently trusted epoch. A changed or
// missing authorization state returns ErrAuthorizationChanged and no write or
// prior result. The authorization state must share the transaction boundary or
// have an equivalent atomic fence; absent that guarantee, do not wire this
// interface to a production authority. In particular, an epoch restored from
// the same backup is not an independent trust root and cannot prevent ABA.
//
// Idempotency keys are scoped to the tenant. After checking authorization it
// must return the original result for an existing same-key/same-digest
// record, or ErrIdempotencyConflict for a different digest, independently of
// the current resource revision. For a new key it must compare the specified
// create/update precondition and return ErrRevisionConflict if it fails.
//
// On success it atomically persists the intent version and current pointer,
// idempotency record with the exact result, durable work item, and publication
// audit facts. An error for which commit cannot be excluded must be reported as
// ErrOutcomeUnknown; callers must retry the same key, not assume rollback. A
// failed transaction must not leave any of those writes partially visible.
// ErrInvalidRequest may be returned only when the authority can establish that
// the request did not commit; if a commit cannot be excluded, return
// ErrOutcomeUnknown instead. Do not mix invalid with an uncertain outcome.
// This interface alone does not implement storage, authorization or etcd.
type CommitStore interface {
	LookupReplay(ctx context.Context, request AtomicCommit) (result CommitResult, found bool, err error)
	CommitIntent(ctx context.Context, request AtomicCommit) (CommitResult, error)
}

// preparedDNSCommitStore accepts a DNS candidate only by checking its exact
// PlanHash against a native release and pinning the referenced immutable group
// in the same publication transaction.
type preparedDNSCommitStore interface {
	CommitPreparedDNSIntent(context.Context, AtomicCommit) (CommitResult, error)
}

type CommitService struct {
	store      CommitStore
	authorizer Authorizer
	audit      AuditAttemptRecorder
}

func NewCommitService(store CommitStore, authorizer Authorizer) (*CommitService, error) {
	if isNilCommitDependency(store) || isNilCommitDependency(authorizer) {
		return nil, fmt.Errorf("store and authorizer are required")
	}
	return &CommitService{store: store, authorizer: authorizer}, nil
}

// NewAuditedCommitService also persists outcomes that did not establish a publication.
func NewAuditedCommitService(store CommitStore, authorizer Authorizer, recorder AuditAttemptRecorder) (*CommitService, error) {
	service, err := NewCommitService(store, authorizer)
	if err != nil {
		return nil, err
	}
	if isNilCommitDependency(recorder) {
		return nil, fmt.Errorf("audit recorder is required")
	}
	service.audit = recorder
	return service, nil
}

// Submit authorizes a change, freezes its content, computes its digest, and
// delegates the complete transaction to the authority. The caller must bind
// ActorID to authenticated identity. This checks only the supported internal
// intent schema and tenant; it does not establish paths, capabilities, preview
// planHash or installation safety and must not be treated as a release flow.
func (s *CommitService) Submit(ctx context.Context, request CommitRequest) (CommitResult, error) {
	return s.submit(ctx, request, commitPolicy)
}

func (s *CommitService) SubmitRoleBinding(ctx context.Context, request CommitRequest) (CommitResult, error) {
	return s.submit(ctx, request, commitRoleBinding)
}

func (s *CommitService) SubmitObjectLibrary(ctx context.Context, request CommitRequest) (CommitResult, error) {
	return s.submit(ctx, request, commitObjectLibrary)
}

func (s *CommitService) SubmitEgressTarget(ctx context.Context, request CommitRequest) (CommitResult, error) {
	return s.submit(ctx, request, commitEgressTarget)
}

type commitKind uint8

const (
	commitPolicy commitKind = iota
	commitRoleBinding
	commitObjectLibrary
	commitEgressTarget
)

type roleBindingCommitStore interface {
	CommitRoleBinding(context.Context, AtomicCommit) (CommitResult, error)
}

type objectLibraryCommitStore interface {
	CommitObjectLibrary(context.Context, AtomicCommit) (CommitResult, error)
}

type egressTargetCommitStore interface {
	CommitEgressTarget(context.Context, AtomicCommit) (CommitResult, error)
}

func (s *CommitService) submit(ctx context.Context, request CommitRequest, kind commitKind) (_ CommitResult, outcome error) {
	if s == nil || isNilCommitDependency(s.store) || isNilCommitDependency(s.authorizer) {
		return CommitResult{}, ErrServiceNotConfigured
	}
	if ctx == nil || len(request.Content) == 0 || len(request.Content) > MaxCommitIntentBytes ||
		request.PlanHash != "" && !validSHA256(request.PlanHash) {
		return CommitResult{}, ErrInvalidRequest
	}
	for _, id := range []string{request.TenantID, request.ResourceID, request.ActorID, request.RequestID, request.IdempotencyKey} {
		if len(id) > MaxCommitIDBytes || !utf8.ValidString(id) || strings.TrimSpace(id) == "" {
			return CommitResult{}, ErrInvalidRequest
		}
	}
	ctx, done := observability.Begin(ctx, "api", "publish", trace.SpanKindInternal)
	observability.OperationID(ctx, request.RequestID)
	defer func() { done(outcome) }()
	switch request.Precondition {
	case CreateIfAbsent:
		if request.ExpectedRevision != 0 {
			return CommitResult{}, ErrInvalidRequest
		}
	case UpdateRevision:
		if request.ExpectedRevision == 0 {
			return CommitResult{}, ErrInvalidRequest
		}
	default:
		return CommitResult{}, ErrInvalidRequest
	}
	content := append([]byte(nil), request.Content...)
	transaction := AtomicCommit{
		TenantID: request.TenantID, ResourceID: request.ResourceID, ActorID: request.ActorID,
		RequestID: request.RequestID, IdempotencyKey: request.IdempotencyKey,
		Precondition: request.Precondition, ExpectedRevision: request.ExpectedRevision, Content: content, PlanHash: request.PlanHash,
	}
	transaction.Digest = commitDigest(transaction)
	contentHash := sha256.Sum256(content)
	authorize := s.authorizer.AuthorizeCommit
	if s.audit != nil {
		if authorizer, ok := s.authorizer.(commitAuditAuthorizer); ok {
			authorize = authorizer.AuthorizeCommitAudit
		}
		defer func() {
			if outcome != nil {
				if err := recordAuditAttempt(ctx, s.audit, transaction, kind.auditMutation(), hex.EncodeToString(contentHash[:]), outcome); err != nil {
					outcome = unknownPublicationCause("could not record the publication audit attempt", err)
				}
			}
		}()
	}
	use := domain.AuthUseRequest{TenantID: request.TenantID, ActorID: request.ActorID, ResourceID: request.ResourceID, Operation: CommitIntentOperation}
	commitPolicyIntent := s.store.CommitIntent
	validated := false
	var binding domain.RoleBindingIntent
	var egress domain.EgressTargetIntent
	// Retry only a conclusively rejected authorization fence, never an
	// uncertain transaction. Bound retries to prevent unbounded contention.
	for attempt := 0; attempt < 2; attempt++ {
		if err := ctx.Err(); err != nil {
			return CommitResult{}, err
		}
		transaction.AuditAuthorization = nil
		grant, err := authorize(ctx, request.ActorID, request.TenantID, request.ResourceID)
		if canceled := ctx.Err(); canceled != nil {
			return CommitResult{}, canceled
		}
		if err != nil {
			if errors.Is(err, ErrAuthorizationUnknown) {
				return CommitResult{}, ErrAuthorizationUnknown
			}
			if onlyErrorCause(err, ErrForbidden) {
				transaction.AuditAuthorization = auditAuthorization(grant, use, false)
				return CommitResult{}, ErrForbidden
			}
			return CommitResult{}, ErrAuthorizationUnknown
		}
		fence, err := AuthorizeFenceUse(grant.Fence, grant.Epoch, use, grant.Decision)
		if err != nil {
			return CommitResult{}, ErrAuthorizationUnknown
		}
		transaction.AuthorizationFence = fence
		transaction.AuditAuthorization = auditAuthorization(grant, use, true)
		transaction.Content = append([]byte(nil), content...)
		prior, found, err := s.store.LookupReplay(ctx, transaction)
		if err != nil {
			if found || prior != (CommitResult{}) {
				return CommitResult{}, unknownPublicationCause("replay lookup returned a result together with an error", err)
			}
			if onlyErrorCause(err, ErrAuthorizationChanged) {
				continue
			}
			if onlyErrorCause(err, ErrIdempotencyConflict) {
				return CommitResult{}, ErrIdempotencyConflict
			}
			return CommitResult{}, unknownPublicationCause("replay lookup could not verify the prior result", err)
		}
		if canceled := ctx.Err(); canceled != nil {
			return CommitResult{}, canceled
		}
		if found {
			if !validCommitResult(request, prior) {
				return CommitResult{}, unknownPublicationCause("the authority returned an invalid replay result", nil)
			}
			return prior, nil
		}
		if prior != (CommitResult{}) {
			return CommitResult{}, unknownPublicationCause("replay lookup returned a result without a matching record", nil)
		}
		if !validated {
			// Reserved resources require their exact typed transaction;
			// a policy submission cannot establish or replace their kind.
			if domain.IsRoleBindingResourceID(request.ResourceID) != (kind == commitRoleBinding) || domain.IsObjectLibraryResourceID(request.ResourceID) != (kind == commitObjectLibrary) || domain.IsEgressTargetResourceID(request.ResourceID) != (kind == commitEgressTarget) {
				return CommitResult{}, ErrInvalidRequest
			}
			// This synthetic label identifies an uncommitted candidate, not an
			// authority revision or evidence of snapshot provenance.
			var validationErr error
			if kind == commitRoleBinding {
				binding, validationErr = compiler.ParseRoleBindingIntent(request.TenantID, content)
				if validationErr == nil && domain.RoleBindingResourceID(binding.Subject) != request.ResourceID {
					validationErr = ErrInvalidRequest
				}
			} else if kind == commitObjectLibrary {
				var library domain.ObjectLibraryIntent
				library, validationErr = compiler.ParseObjectLibraryIntent(request.TenantID, content)
				if validationErr == nil && domain.ObjectLibraryResourceID(library.TenantID, library.LibraryID) != request.ResourceID {
					validationErr = ErrInvalidRequest
				}
			} else if kind == commitEgressTarget {
				egress, validationErr = compiler.ParseEgressTargetIntent(request.TenantID, content)
				if validationErr == nil && domain.EgressTargetResourceID(egress.TenantID, egress.EgressID) != request.ResourceID {
					validationErr = ErrInvalidRequest
				}
			} else {
				_, validationErr = compiler.AnalyzeIntentSnapshot(request.TenantID, domain.Snapshot{
					Kind: domain.SnapshotIntent, Version: "candidate-uncommitted",
					Digest: hex.EncodeToString(contentHash[:]), Content: content,
				})
				if compiler.IsDNSPolicyCapabilityRejection(validationErr) && request.PlanHash != "" {
					if store, ok := s.store.(preparedDNSCommitStore); ok {
						commitPolicyIntent, validationErr = store.CommitPreparedDNSIntent, nil
					}
				}
			}
			if canceled := ctx.Err(); canceled != nil {
				return CommitResult{}, canceled
			}
			if validationErr != nil {
				if compiler.IsDNSPolicyCapabilityRejection(validationErr) {
					return CommitResult{}, RejectCompilation(validationErr)
				}
				return CommitResult{}, ErrInvalidRequest
			}
			validated = true
		}
		// A store must not be able to change the frozen bytes used by a
		// subsequent authorization-fence retry.
		transaction.Content = append([]byte(nil), content...)
		transaction.PolicyReadFence = domain.AuthFencePreconditions{}
		transaction.EgressInputReadFence, transaction.EgressObservationReadFence = domain.AuthFencePreconditions{}, domain.AuthFencePreconditions{}
		if kind == commitRoleBinding && binding.Managed {
			transaction.PolicyReadFence, err = s.authorizeIntentReadWithFence(ctx, request.ActorID, request.TenantID, binding.Policy.ResourceID, fence)
			if onlyErrorCause(err, ErrAuthorizationChanged) {
				continue
			}
			if err != nil {
				return CommitResult{}, err
			}
		}
		if kind == commitEgressTarget {
			transaction.EgressInputReadFence, transaction.EgressObservationReadFence, err = s.authorizeEgressTargetInputs(ctx, request.ActorID, egress, fence)
			if onlyErrorCause(err, ErrAuthorizationChanged) {
				continue
			}
			if err != nil {
				return CommitResult{}, err
			}
		}
		var result CommitResult
		if kind == commitRoleBinding {
			store, ok := s.store.(roleBindingCommitStore)
			if !ok {
				return CommitResult{}, ErrServiceNotConfigured
			}
			result, err = store.CommitRoleBinding(ctx, transaction)
		} else if kind == commitObjectLibrary {
			store, ok := s.store.(objectLibraryCommitStore)
			if !ok {
				return CommitResult{}, ErrServiceNotConfigured
			}
			result, err = store.CommitObjectLibrary(ctx, transaction)
		} else if kind == commitEgressTarget {
			store, ok := s.store.(egressTargetCommitStore)
			if !ok {
				return CommitResult{}, ErrServiceNotConfigured
			}
			result, err = store.CommitEgressTarget(ctx, transaction)
		} else {
			result, err = commitPolicyIntent(ctx, transaction)
		}
		if err != nil {
			if result != (CommitResult{}) {
				return CommitResult{}, unknownPublicationCause("the storage write returned a result together with an error", err)
			}
			if errors.Is(err, ErrOutcomeUnknown) {
				return CommitResult{}, unknownPublicationCause("storage did not establish a committed result", err)
			}
			if diagnostic, ok := CompilationRejectionDiagnostic(err); ok {
				return CommitResult{}, planRejection{diagnostic}
			}
			for _, rejection := range []error{ErrPlanRejected, ErrPlanConflict} {
				if onlyErrorCause(err, rejection) {
					return CommitResult{}, rejection
				}
			}
			if errors.Is(err, ErrInvalidRequest) {
				if onlyErrorCause(err, ErrInvalidRequest) {
					return CommitResult{}, ErrInvalidRequest
				}
				return CommitResult{}, unknownPublicationCause("invalid request also returned an unrelated storage failure", err)
			}
			changed := errors.Is(err, ErrAuthorizationChanged)
			revisionConflict := errors.Is(err, ErrRevisionConflict)
			keyConflict := errors.Is(err, ErrIdempotencyConflict)
			if changed {
				if onlyErrorCause(err, ErrAuthorizationChanged) {
					continue
				}
				return CommitResult{}, unknownPublicationCause("authorization changed together with an unrelated storage failure", err)
			}
			if revisionConflict {
				if onlyErrorCause(err, ErrRevisionConflict) {
					return CommitResult{}, err
				}
				return CommitResult{}, unknownPublicationCause("revision conflict also returned an unrelated storage failure", err)
			}
			if keyConflict {
				if onlyErrorCause(err, ErrIdempotencyConflict) {
					return CommitResult{}, err
				}
				return CommitResult{}, unknownPublicationCause("idempotency conflict also returned an unrelated storage failure", err)
			}
			return CommitResult{}, unknownPublicationCause("storage did not establish a committed result", err)
		}
		if !validCommitResult(request, result) {
			return CommitResult{}, unknownPublicationCause("the authority returned an invalid commit result", nil)
		}
		return result, nil
	}
	return CommitResult{}, ErrAuthorizationChanged
}

func validCommitResult(request CommitRequest, result CommitResult) bool {
	return result.Revision != 0 && (request.Precondition != UpdateRevision || result.Revision > request.ExpectedRevision) && strings.TrimSpace(result.WorkID) != ""
}

func isNilCommitDependency(value any) bool {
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

// A mixed error cannot establish a definitive rejection. Bound wrapper
// traversal and fail closed when a dependency reports multiple causes.
func onlyErrorCause(err, target error) bool {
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

func commitDigest(request AtomicCommit) [sha256.Size]byte {
	return request.RequestDigest()
}

// RequestDigest preserves the original replay identity of intent-only
// requests. A published plan is part of the request identity.
func (request AtomicCommit) RequestDigest() [sha256.Size]byte {
	h := sha256.New()
	for _, field := range []string{"switchyard.intent.commit.v1", request.TenantID, request.ResourceID, request.ActorID, string(request.Precondition)} {
		writeDigestField(h, []byte(field))
	}
	var revision [8]byte
	binary.BigEndian.PutUint64(revision[:], request.ExpectedRevision)
	writeDigestField(h, revision[:])
	writeDigestField(h, request.Content)
	if request.PlanHash != "" {
		writeDigestField(h, []byte(request.PlanHash))
	}
	var result [sha256.Size]byte
	copy(result[:], h.Sum(nil))
	return result
}

func validSHA256(value string) bool {
	if len(value) != sha256.Size*2 || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func writeDigestField(h hash.Hash, value []byte) {
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(value)))
	_, _ = h.Write(length[:])
	_, _ = h.Write(value)
}
