// Package work exposes the authorized lookup of a recorded intent commit.
// It does not provide production authentication, an authority, or installation.
package work

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	kerrors "github.com/go-kratos/kratos/v2/errors"
	"google.golang.org/protobuf/proto"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/inventory"
)

// Query must authorize the authenticated actor before exposing existence and
// protect the read with the same active authorization fence. An error must
// carry a zero record; unknown or contradictory outcomes fail closed.
type Query interface {
	Get(context.Context, controller.WorkQueryRequest) (controller.WorkRecord, error)
}

type artifactQuery interface {
	GetArtifact(context.Context, controller.WorkQueryRequest) (controller.WorkRecord, error)
}

type Service struct {
	auth  inventory.Authenticator
	query Query
}

// New only assembles supplied boundaries. It does not configure a listener,
// authentication, authorization, storage, or a recovery-safe epoch.
func New(auth inventory.Authenticator, query Query) (*Service, error) {
	if nilValue(auth) || nilValue(query) {
		return nil, fmt.Errorf("authenticator and work query are required")
	}
	return &Service{auth: auth, query: query}, nil
}

func (s *Service) get(ctx context.Context, in *v1.GetCommitWorkRequest) (*v1.GetCommitWorkResponse, error) {
	row, err := s.read(ctx, in, func(ctx context.Context, request controller.WorkQueryRequest) (controller.WorkRecord, error) {
		return s.query.Get(ctx, request)
	})
	if err != nil {
		return nil, err
	}
	return commitWorkResponse(row)
}

func commitWorkResponse(row controller.WorkRecord) (*v1.GetCommitWorkResponse, error) {
	installation, ok := routedWorkResponse(row.Installation)
	if !ok || installation != nil && row.PlanHash == "" {
		return nil, unavailable()
	}
	binding, bindingOK := roleBindingWorkResponse(row.RoleBindingInstallation, row.Revision)
	if !bindingOK || binding != nil && (row.PlanHash == "" || installation != nil || !domain.IsRoleBindingResourceID(row.ResourceID)) {
		return nil, unavailable()
	}
	return &v1.GetCommitWorkResponse{TenantId: row.TenantID, ResourceId: row.ResourceID, WorkId: row.WorkID, Revision: row.Revision,
		PlanHash: row.PlanHash, ArtifactDigest: row.ArtifactDigest, RoutedInstallation: installation, RoleBindingInstallation: binding}, nil
}

// GetCommitWorkForActor composes an already authenticated in-process request.
// The caller owns the session hold. Work authorization still runs independently;
// no transport accepts an actor ID from a browser or RPC payload.
func (s *Service) GetCommitWorkForActor(ctx context.Context, actor string, in *v1.GetCommitWorkRequest) (*v1.GetCommitWorkResponse, error) {
	row, err := s.readForActor(ctx, actor, in, s.query.Get)
	if err != nil {
		return nil, err
	}
	return commitWorkResponse(row)
}

func (s *Service) getArtifact(ctx context.Context, in *v1.GetCommitWorkRequest) (*v1.GetCommitWorkArtifactResponse, error) {
	if s == nil {
		return nil, unavailable()
	}
	query, ok := s.query.(artifactQuery)
	if !ok || nilValue(query) {
		return nil, unavailable()
	}
	row, err := s.read(ctx, in, query.GetArtifact)
	if err != nil {
		return nil, err
	}
	if row.Artifact == nil || len(row.Artifact.Content) == 0 || len(row.Artifact.Content) > controller.MaxWorkArtifactBytes ||
		len(row.PlanHash) != 64 || len(row.ArtifactDigest) != 64 {
		return nil, unavailable()
	}
	return &v1.GetCommitWorkArtifactResponse{TenantId: row.TenantID, ResourceId: row.ResourceID, WorkId: row.WorkID,
		Revision: row.Revision, PlanHash: row.PlanHash, ArtifactDigest: row.ArtifactDigest, Artifact: row.Artifact.Content}, nil
}

func (s *Service) read(ctx context.Context, in *v1.GetCommitWorkRequest,
	query func(context.Context, controller.WorkQueryRequest) (controller.WorkRecord, error),
) (controller.WorkRecord, error) {
	var empty controller.WorkRecord
	if ctx == nil || in == nil || len(in.ProtoReflect().GetUnknown()) != 0 || !validID(in.TenantId) || !validID(in.ResourceId) || !validWorkID(in.WorkId) {
		return empty, invalid()
	}
	actor, err := s.authenticate(ctx)
	if err != nil {
		return empty, err
	}
	return s.readForActor(ctx, actor, in, query)
}

func (s *Service) readForActor(ctx context.Context, actor string, in *v1.GetCommitWorkRequest, query func(context.Context, controller.WorkQueryRequest) (controller.WorkRecord, error)) (controller.WorkRecord, error) {
	var empty controller.WorkRecord
	if ctx == nil || in == nil || !validID(actor) || len(in.ProtoReflect().GetUnknown()) != 0 || !validID(in.TenantId) || !validID(in.ResourceId) || !validWorkID(in.WorkId) {
		return empty, invalid()
	}
	row, err := query(ctx, controller.WorkQueryRequest{TenantID: in.TenantId, ResourceID: in.ResourceId, ActorID: actor, WorkID: in.WorkId})
	if ctx.Err() != nil || (err != nil && row != (controller.WorkRecord{})) {
		return empty, unavailable()
	}
	if onlyCause(err, controller.ErrForbidden) {
		return empty, kerrors.Forbidden("PERMISSION_DENIED", "Access is denied")
	}
	if onlyCause(err, controller.ErrWorkNotFound) {
		return empty, kerrors.NotFound("WORK_NOT_FOUND", "Work was not found")
	}
	if onlyCause(err, controller.ErrWorkArtifactNotFound) {
		return empty, kerrors.NotFound("ARTIFACT_NOT_PUBLISHED", "Work has no published artifact")
	}
	if err != nil || row.TenantID != in.TenantId || row.ResourceID != in.ResourceId || row.WorkID != in.WorkId || row.Revision == 0 {
		return empty, unavailable()
	}
	return row, nil
}

func (s *Service) authenticate(ctx context.Context) (string, error) {
	if s == nil || nilValue(s.auth) || nilValue(s.query) || ctx.Err() != nil {
		return "", unavailable()
	}
	principal, err := s.auth.Authenticate(ctx)
	if ctx.Err() != nil || (err != nil && principal != (inventory.Principal{})) {
		return "", unavailable()
	}
	if onlyCause(err, inventory.ErrUnauthenticated) || (err == nil && strings.TrimSpace(principal.ID) == "") {
		return "", kerrors.Unauthorized("UNAUTHENTICATED", "Authentication is required")
	}
	if err != nil || !validID(principal.ID) {
		return "", unavailable()
	}
	return principal.ID, nil
}

func routedWorkResponse(status *domain.RoutedWorkStatus) (*v1.RoutedInstallationStatus, bool) {
	if status == nil {
		return nil, true
	}
	phase := routedWorkPhase(status.Phase)
	if phase == v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_UNSPECIFIED ||
		len(status.Nodes) > 32 || status.DesiredRevision == 0 && (status.Phase != domain.RoutedInstallUnknown || len(status.Nodes) != 0) {
		return nil, false
	}
	out := &v1.RoutedInstallationStatus{Phase: phase, DesiredRevision: status.DesiredRevision}
	for _, node := range status.Nodes {
		nodePhase := routedWorkPhase(node.Phase)
		knownConflict := domain.ValidRoutedConflictReason(node.ConflictReason) || node.ConflictReason == domain.OPNsenseConflictGateway
		if !validID(node.NodeID) || !validID(node.NamespaceID) ||
			nodePhase == v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_UNSPECIFIED || node.Phase == domain.RoutedInstallPartial ||
			(node.ConfirmedRevision == 0) != (node.ObservedDigest == "") || node.ConfirmedRevision > status.DesiredRevision ||
			(node.Phase == domain.RoutedInstallConflicted && (!knownConflict || node.ConfirmedRevision == 0)) ||
			(node.Phase != domain.RoutedInstallConflicted && node.ConflictReason != "") {
			return nil, false
		}
		row := &v1.RoutedNodeInstallation{NodeId: node.NodeID, NamespaceId: node.NamespaceID,
			Phase: nodePhase, ConfirmedRevision: node.ConfirmedRevision, ObservedDigest: node.ObservedDigest, ConflictReason: node.ConflictReason}
		switch node.NativeHealth {
		case "":
		case domain.RoleBindingHealthUnobserved:
			row.NativeHealth = v1.RoleBindingNativeHealth_ROLE_BINDING_NATIVE_HEALTH_UNOBSERVED
		case domain.RoleBindingHealthFresh:
			row.NativeHealth = v1.RoleBindingNativeHealth_ROLE_BINDING_NATIVE_HEALTH_FRESH
		case domain.RoleBindingHealthStale:
			row.NativeHealth = v1.RoleBindingNativeHealth_ROLE_BINDING_NATIVE_HEALTH_STALE
		case domain.RoleBindingHealthUnknown:
			row.NativeHealth = v1.RoleBindingNativeHealth_ROLE_BINDING_NATIVE_HEALTH_UNKNOWN
		default:
			return nil, false
		}
		observed := node.NativeHealth != "" && node.NativeHealth != domain.RoleBindingHealthUnobserved
		if observed {
			at, err := time.Parse(time.RFC3339Nano, node.NativeObservedAt)
			if err != nil || at.UTC().Format(time.RFC3339Nano) != node.NativeObservedAt || node.Phase != domain.RoutedInstallConfirmed {
				return nil, false
			}
			row.NativeObservedAt = node.NativeObservedAt
		} else if node.NativeObservedAt != "" {
			return nil, false
		}
		out.Nodes = append(out.Nodes, row)
	}
	if len(status.Stages) > 128 {
		return nil, false
	}
	for _, stage := range status.Stages {
		if !validID(stage.NodeID) || !validID(stage.NamespaceID) || !stage.Stage.IsRouteStage() {
			return nil, false
		}
		switch stage.State {
		case "waiting", "running", "unknown", "failed":
			if stage.ObservedAt != "" {
				return nil, false
			}
		case "confirmed":
			if _, err := time.Parse(time.RFC3339Nano, stage.ObservedAt); err != nil {
				return nil, false
			}
		default:
			return nil, false
		}
		progress := &v1.RoutedStageProgress{NodeId: stage.NodeID, NamespaceId: stage.NamespaceID,
			Stage: string(stage.Stage), State: stage.State, ObservedAt: stage.ObservedAt}
		if stage.FailureCode != "" || stage.FailureSummary != "" || stage.FailureAt != "" {
			if stage.Stage != domain.ActivateIngress || stage.State == "confirmed" ||
				!domain.ValidActivationFailureSummary("", stage.FailureCode, stage.FailureSummary) {
				return nil, false
			}
			if at, err := time.Parse(time.RFC3339Nano, stage.FailureAt); err != nil || at.UTC().Format(time.RFC3339Nano) != stage.FailureAt {
				return nil, false
			}
			progress.FailureCode = proto.String(stage.FailureCode)
			progress.FailureSummary = proto.String(stage.FailureSummary)
			progress.FailureAt = proto.String(stage.FailureAt)
		} else if stage.State == "failed" {
			return nil, false
		}
		if stage.WaitingCode != "" {
			message := domain.RouteStageWaitingMessage(stage.WaitingCode)
			if stage.Stage != domain.ActivateIngress || (stage.State != "waiting" && stage.State != "failed") || message == "" {
				return nil, false
			}
			progress.WaitingCode = proto.String(stage.WaitingCode)
			progress.WaitingSummary = proto.String(message)
		}
		out.Stages = append(out.Stages, progress)
	}
	return out, true
}

func routedWorkPhase(phase domain.RoutedInstallPhase) v1.RoutedInstallationPhase {
	switch phase {
	case domain.RoutedInstallUnknown:
		return v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_UNKNOWN
	case domain.RoutedInstallAwaiting:
		return v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_AWAITING_CONFIRMATION
	case domain.RoutedInstallPartial:
		return v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_PARTIAL
	case domain.RoutedInstallConfirmed:
		return v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED
	case domain.RoutedInstallSuperseded:
		return v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_SUPERSEDED
	case domain.RoutedInstallConflicted:
		return v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFLICTED
	default:
		return v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_UNSPECIFIED
	}
}

func invalid() error { return kerrors.BadRequest("INVALID_REQUEST", "A valid work query is required") }
func unavailable() error {
	return kerrors.ServiceUnavailable("WORK_UNAVAILABLE", "Work query is unavailable")
}

func validID(value string) bool {
	return value != "" && len(value) <= controller.MaxCommitIDBytes && utf8.ValidString(value) && strings.TrimSpace(value) == value && !strings.ContainsFunc(value, unicode.IsControl)
}

func validWorkID(value string) bool {
	if len(value) != 69 || !strings.HasPrefix(value, "work-") {
		return false
	}
	for _, b := range value[5:] {
		if !(b >= '0' && b <= '9') && !(b >= 'a' && b <= 'f') {
			return false
		}
	}
	return true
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

// A joined error with multiple causes is not a definitive denial or absence.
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
