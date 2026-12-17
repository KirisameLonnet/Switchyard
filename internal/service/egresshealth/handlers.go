package egresshealth

import (
	"context"
	"strings"
	"time"

	kerrors "github.com/go-kratos/kratos/v2/errors"
	"google.golang.org/protobuf/proto"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

const MaxResponseBytes = 4 << 20

func (s *Service) ListEgressHealth(ctx context.Context, in *v1.ListEgressHealthRequest) (*v1.ListEgressHealthResponse, error) {
	if in == nil || len(in.ProtoReflect().GetUnknown()) != 0 || !validID(in.TenantId) {
		return nil, invalid()
	}
	actor, err := s.principal(ctx)
	if err != nil {
		return nil, err
	}
	view, err := s.operations.ListEgressHealth(ctx, actor, in.TenantId)
	if err != nil {
		return nil, mapError(err)
	}
	out := &v1.ListEgressHealthResponse{TenantId: view.TenantID, AuthorizationRevision: view.AuthorizationRevision,
		Complete: view.Complete, Nodes: make([]*v1.EgressHealthNode, 0, len(view.Nodes))}
	for _, item := range view.Nodes {
		out.Nodes = append(out.Nodes, nodeProto(item))
	}
	if proto.Size(out) > MaxResponseBytes {
		return nil, unavailable("RESPONSE_UNAVAILABLE")
	}
	return out, nil
}

func (s *Service) PinEgressHealth(ctx context.Context, in *v1.PinEgressHealthRequest) (*v1.EgressDirective, error) {
	if in == nil || len(in.ProtoReflect().GetUnknown()) != 0 || !validID(in.TenantId) || !validID(in.NodeId) ||
		!validID(in.NamespaceId) || !validID(in.GroupKey) || !validDigest(in.PlanHash) || !validID(in.EgressId) {
		return nil, invalid()
	}
	actor, err := s.principal(ctx)
	if err != nil {
		return nil, err
	}
	directive, err := s.operations.PinEgressHealth(ctx, controller.EgressDirectiveRequest{TenantID: in.TenantId,
		NodeID: in.NodeId, NamespaceID: in.NamespaceId, GroupID: in.GroupKey, PlanHash: in.PlanHash, EgressID: in.EgressId,
		ActorID: actor, RequestID: in.GetRequestId()})
	if err != nil {
		return nil, mapError(err)
	}
	return directiveProto(directive), nil
}

func (s *Service) ReleaseEgressHealth(ctx context.Context, in *v1.ReleaseEgressHealthRequest) (*v1.EgressDirective, error) {
	if in == nil || len(in.ProtoReflect().GetUnknown()) != 0 || !validID(in.TenantId) || !validID(in.NodeId) ||
		!validID(in.NamespaceId) || !validID(in.GroupKey) || !validDigest(in.PlanHash) {
		return nil, invalid()
	}
	actor, err := s.principal(ctx)
	if err != nil {
		return nil, err
	}
	directive, err := s.operations.ReleaseEgressHealth(ctx, controller.EgressDirectiveRequest{TenantID: in.TenantId,
		NodeID: in.NodeId, NamespaceID: in.NamespaceId, GroupID: in.GroupKey, PlanHash: in.PlanHash,
		ActorID: actor, RequestID: in.GetRequestId()})
	if err != nil {
		return nil, mapError(err)
	}
	return directiveProto(directive), nil
}

func (s *Service) LimitEgressHealth(ctx context.Context, in *v1.LimitEgressHealthRequest) (*v1.EgressDirective, error) {
	if in == nil || len(in.ProtoReflect().GetUnknown()) != 0 || !validID(in.TenantId) || !validID(in.NodeId) ||
		!validID(in.NamespaceId) || !validID(in.GroupKey) || !validDigest(in.PlanHash) ||
		in.MaxSwitches == 0 || in.MaxSwitches > domain.EgressSwitchMaxPerLimit ||
		in.SwitchWindowSeconds == 0 || in.SwitchWindowSeconds > uint64(domain.EgressSwitchMaxWindow/time.Second) ||
		in.CooldownSeconds > uint64(domain.EgressSwitchMaxCooldown/time.Second) ||
		(in.CeilingEgressId != "" && !validID(in.CeilingEgressId)) {
		return nil, invalid()
	}
	actor, err := s.principal(ctx)
	if err != nil {
		return nil, err
	}
	directive, err := s.operations.LimitEgressHealth(ctx, controller.EgressDirectiveRequest{TenantID: in.TenantId,
		NodeID: in.NodeId, NamespaceID: in.NamespaceId, GroupID: in.GroupKey, PlanHash: in.PlanHash,
		MaxSwitches: in.MaxSwitches, SwitchWindow: time.Duration(in.SwitchWindowSeconds) * time.Second,
		Cooldown:        time.Duration(in.CooldownSeconds) * time.Second,
		CeilingEgressID: in.CeilingEgressId, ActorID: actor, RequestID: in.GetRequestId()})
	if err != nil {
		return nil, mapError(err)
	}
	return directiveProto(directive), nil
}

func nodeProto(node domain.EgressHealthNode) *v1.EgressHealthNode {
	out := &v1.EgressHealthNode{NodeId: node.NodeID, Alias: node.Alias, Namespaces: make([]*v1.EgressHealthNamespace, 0, len(node.Namespaces))}
	for _, namespace := range node.Namespaces {
		item := &v1.EgressHealthNamespace{NamespaceId: namespace.NamespaceID, Alias: namespace.Alias,
			Groups: make([]*v1.EgressHealthGroup, 0, len(namespace.Groups))}
		for _, group := range namespace.Groups {
			item.Groups = append(item.Groups, groupProto(group))
		}
		out.Namespaces = append(out.Namespaces, item)
	}
	return out
}

func groupProto(group domain.EgressHealthGroup) *v1.EgressHealthGroup {
	out := &v1.EgressHealthGroup{GroupKey: group.GroupID, Title: group.Title, PlanHash: group.PlanHash,
		EffectiveEgressId: group.Effective, Mode: string(group.Mode), Blocked: group.Blocked,
		LastObservedAt: group.LastObservedAt, EvidenceGap: group.Gap,
		Egresses: make([]*v1.EgressHealthEgress, 0, len(group.Egresses)),
		Switches: make([]*v1.EgressHealthSwitch, 0, len(group.Switches)),
		Alerts:   make([]*v1.EgressHealthAlert, 0, len(group.Alerts))}
	for _, egress := range group.Egresses {
		out.Egresses = append(out.Egresses, &v1.EgressHealthEgress{EgressId: egress.EgressID, Alias: egress.Alias,
			Phase: string(egress.Phase), LatencyMillis: uint64(egress.Latency / time.Millisecond), ObservedAt: egress.ObservedAt,
			Failure: string(egress.Failure), Position: uint32(egress.Position), CarrierUp: egress.CarrierUp})
	}
	for _, record := range group.Switches {
		out.Switches = append(out.Switches, &v1.EgressHealthSwitch{At: record.At, FromEgressId: record.FromEgress,
			ToEgressId: record.ToEgress, Reason: record.Reason, Mode: string(record.Mode),
			Blocked: record.Blocked, Gap: record.Gap, Evidence: switchEvidence(record.Evidence)})
	}
	for _, alert := range group.Alerts {
		out.Alerts = append(out.Alerts, &v1.EgressHealthAlert{At: alert.At, Kind: string(alert.Kind),
			EgressId: alert.EgressID, Reason: alert.Reason})
	}
	if group.Drift != nil {
		out.Drift = &v1.EgressHealthDrift{ObservedAt: group.Drift.ObservedAt, ExpectedEgressId: group.Drift.ExpectedEgress,
			ObservedEgressId: group.Drift.ObservedEgress}
	}
	return out
}

// switchEvidence describes why the node moved in operator language. The numeric
// positions are internal and never appear here.
func switchEvidence(evidence domain.EgressSwitchEvidence) string {
	from, to := probePhaseLabel(evidence.FromPhase), probePhaseLabel(evidence.ToPhase)
	if evidence.FromFailure != "" {
		return from + "（" + probeFailureLabel(evidence.FromFailure) + "），" + to
	}
	return from + "，" + to
}

func probePhaseLabel(phase domain.EgressHealthPhase) string {
	switch phase {
	case domain.EgressHealthHealthy:
		return "探测正常"
	case domain.EgressHealthSuspect:
		return "探测间断"
	case domain.EgressHealthDown:
		return "探测故障"
	case domain.EgressHealthRecovering:
		return "恢复中"
	default:
		return "未知"
	}
}

func probeFailureLabel(failure domain.EgressProbeFailure) string {
	switch failure {
	case domain.EgressProbeTimedOut:
		return "超时"
	case domain.EgressProbeUnreachable:
		return "不可达"
	case domain.EgressProbeUnexpectedStatus:
		return "响应异常"
	case domain.EgressProbeCarrierDown:
		return "网卡断开"
	case domain.EgressProbeCarrierUnknown:
		return "网卡状态未知"
	default:
		return "未知"
	}
}

func directiveProto(directive domain.EgressSwitchGroupDirective) *v1.EgressDirective {
	out := &v1.EgressDirective{OperationId: directive.OperationID, State: "pending", IssuedAt: directive.IssuedAt,
		ExpiresAt: directive.ExpiresAt, PlanHash: directive.PlanHash, GroupKey: directive.GroupID, Mode: string(directive.Directive.Mode)}
	if directive.Pin != nil {
		out.Position = uint32(directive.Pin.Position)
	}
	return out
}

func validDigest(value string) bool {
	if len(value) != 64 || strings.ToLower(value) != value {
		return false
	}
	for _, ch := range value {
		if !(ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'f') {
			return false
		}
	}
	return true
}

func mapError(err error) error {
	switch {
	case onlyCause(err, controller.ErrForbidden):
		return kerrors.Forbidden("PERMISSION_DENIED", "Access is denied")
	case onlyCause(err, controller.ErrInvalidRequest), onlyCause(err, domain.ErrEgressSwitchDirective):
		return invalid()
	case onlyCause(err, controller.ErrIntentNotFound):
		return kerrors.NotFound("NODE_NOT_FOUND", "The node or selector was not found")
	case onlyCause(err, controller.ErrRevisionConflict), onlyCause(err, controller.ErrPlanConflict):
		return kerrors.Conflict("REVISION_CONFLICT", "The node's published version changed; refresh and try again")
	case onlyCause(err, controller.ErrAuthorizationChanged), onlyCause(err, controller.ErrAuthorizationUnknown):
		return unavailable("AUTHORIZATION_UNAVAILABLE")
	default:
		return unavailable("OUTCOME_UNKNOWN")
	}
}
