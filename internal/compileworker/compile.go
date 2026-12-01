// Package compileworker defines the internal versioned frozen-input compiler protocol.
package compileworker

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"

	"go.opentelemetry.io/otel/trace"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/observability"
)

const protocol = "switchyard.compile.v1"

const (
	Policy        = "policy"
	RoleBinding   = "role_binding"
	ObjectLibrary = "object_library"
	EgressTarget  = "egress_target"
)

// Request contains only values already selected and pinned by the caller.
// The compiler process has no authority credentials and cannot publish.
type Request struct {
	Kind            string                          `json:"kind"`
	OperationID     string                          `json:"operationId,omitempty"`
	TenantID        string                          `json:"tenantId,omitempty"`
	ResourceID      string                          `json:"resourceId,omitempty"`
	Revision        uint64                          `json:"revision,omitempty"`
	Candidate       []byte                          `json:"candidate,omitempty"`
	CompilerVersion string                          `json:"compilerVersion,omitempty"`
	Snapshots       []domain.Snapshot               `json:"snapshots,omitempty"`
	Inputs          *domain.CompilationInputs       `json:"inputs,omitempty"`
	BindingBaseline *domain.RoleBindingVersion      `json:"bindingBaseline,omitempty"`
	BindingPolicy   *domain.Snapshot                `json:"bindingPolicy,omitempty"`
	ObjectBaseline  *compiler.ObjectLibraryBaseline `json:"objectBaseline,omitempty"`
	ObjectSource    *domain.Snapshot                `json:"objectSource,omitempty"`
	EgressBaseline  *compiler.EgressTargetBaseline  `json:"egressBaseline,omitempty"`
	EgressFacts     *domain.EgressInterfaceFacts    `json:"egressFacts,omitempty"`
}

type Result struct {
	Artifact []byte `json:"artifact"`
	PlanHash string `json:"planHash"`
}

type Executor interface {
	Compile(context.Context, Request) (Result, error)
}

type Local struct{}

func (Local) Compile(ctx context.Context, request Request) (result Result, err error) {
	if ctx.Err() != nil {
		return result, ctx.Err()
	}
	switch request.Kind {
	case Policy, RoleBinding, ObjectLibrary, EgressTarget:
	default:
		return result, controller.ErrPlanRejected
	}
	ctx, done := observability.Begin(ctx, "compiler", request.Kind, trace.SpanKindInternal)
	observability.OperationID(ctx, request.OperationID)
	defer func() { done(err) }()

	switch request.Kind {
	case Policy:
		result.Artifact, result.PlanHash, err = compiler.CompileArtifact(request.TenantID, request.CompilerVersion, request.Snapshots)
	case RoleBinding:
		if request.Inputs == nil {
			return Result{}, controller.ErrPlanRejected
		}
		result.Artifact, result.PlanHash, err = compiler.CompileRoleBindingRelease(*request.Inputs, request.Revision, request.Candidate, request.BindingBaseline, request.BindingPolicy)
	case ObjectLibrary:
		result.Artifact, result.PlanHash, err = compiler.CompileObjectLibraryRelease(request.TenantID, request.ResourceID, request.Revision, request.Candidate, request.ObjectBaseline, request.ObjectSource)
	case EgressTarget:
		if request.Inputs == nil || request.EgressFacts == nil {
			return Result{}, controller.ErrPlanRejected
		}
		result.Artifact, result.PlanHash, err = compiler.CompileEgressTargetRelease(request.TenantID, request.ResourceID, request.Revision, request.Candidate, request.EgressBaseline, *request.EgressFacts, *request.Inputs)
	}
	if err != nil {
		return Result{}, controller.RejectCompilation(err)
	}
	if len(result.Artifact) == 0 || len(result.Artifact) > controller.MaxWorkArtifactBytes {
		return Result{}, controller.ErrPlanRejected
	}
	return result, ctx.Err()
}

func validateResult(request Request, result Result) error {
	if _, err := hex.DecodeString(result.PlanHash); err != nil || len(result.PlanHash) != 64 ||
		strings.ToLower(result.PlanHash) != result.PlanHash ||
		len(result.Artifact) == 0 || len(result.Artifact) > controller.MaxWorkArtifactBytes {
		return controller.ErrOutcomeUnknown
	}
	switch request.Kind {
	case Policy:
		manifest, err := compiler.BuildSnapshotManifest(request.CompilerVersion, request.Snapshots)
		var encoded struct {
			Inputs   domain.SnapshotManifest `json:"inputs"`
			PlanHash string                  `json:"planHash"`
		}
		if err == nil && json.Unmarshal(result.Artifact, &encoded) == nil && encoded.PlanHash == result.PlanHash &&
			manifest.CompilerVersion == encoded.Inputs.CompilerVersion && slices.Equal(manifest.Snapshots, encoded.Inputs.Snapshots) {
			return nil
		}
	case RoleBinding:
		if request.Inputs == nil {
			break
		}
		got, err := compiler.VerifyRoleBindingRelease(result.Artifact, request.Inputs.TenantID, request.Inputs.ResourceID, result.PlanHash)
		if err == nil && got.IR.Revision == request.Revision && bytes.Equal(got.IR.BindingJSON, request.Candidate) {
			return nil
		}
	case ObjectLibrary:
		got, err := compiler.VerifyObjectLibraryRelease(result.Artifact, request.TenantID, request.ResourceID, result.PlanHash)
		if err == nil && got.Revision == request.Revision && bytes.Equal(got.CandidateJSON, request.Candidate) {
			return nil
		}
	case EgressTarget:
		got, err := compiler.VerifyEgressTargetRelease(result.Artifact, request.TenantID, request.ResourceID, result.PlanHash)
		if err == nil && got.Revision == request.Revision && bytes.Equal(got.CandidateJSON, request.Candidate) {
			return nil
		}
	}
	return controller.ErrOutcomeUnknown
}
