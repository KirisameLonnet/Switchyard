package work

import (
	"context"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"

	"google.golang.org/protobuf/reflect/protoreflect"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

type trafficQuery interface {
	GetTraffic(context.Context, controller.WorkQueryRequest, compiler.PublishedTrafficQuery) (controller.WorkRecord, error)
}

func parseWorkTraffic(values url.Values) (*v1.InspectWorkTrafficRequest, bool) {
	in := &v1.InspectWorkTrafficRequest{}
	message := in.ProtoReflect()
	fields := message.Descriptor().Fields()
	for name, vals := range values {
		field := fields.ByJSONName(name)
		if field == nil || field.Kind() != protoreflect.StringKind || len(vals) != 1 || vals[0] == "" {
			return nil, false
		}
		message.Set(field, protoreflect.ValueOfString(vals[0]))
	}
	return in, true
}

func parseTrafficRequest(in *v1.InspectWorkTrafficRequest) (compiler.PublishedTrafficQuery, bool) {
	var empty compiler.PublishedTrafficQuery
	if in == nil || len(in.ProtoReflect().GetUnknown()) != 0 || !validID(in.NodeId) || !validID(in.NamespaceId) ||
		(in.RoleId == "") != (in.IngressPointId == "") {
		return empty, false
	}
	if in.RoleId != "" && !(domain.RoleBindingSubject{TenantID: in.TenantId, NodeID: in.NodeId,
		IngressPointID: in.IngressPointId, SubjectID: in.RoleId}).Valid() {
		return empty, false
	}
	query := compiler.PublishedTrafficQuery{NodeID: in.NodeId, NamespaceID: in.NamespaceId, RoleID: in.RoleId,
		IngressPointID: in.IngressPointId, SubjectID: in.SubjectId, Interface: in.IngressInterface}
	if in.Destination == "" {
		return query, in.Source == "" && in.IpProtocol == "" && in.DestinationPort == "" && in.SubjectId == "" && in.IngressInterface == ""
	}
	if !validID(in.SubjectId) || !validID(in.IngressInterface) || len(in.IngressInterface) > 15 {
		return empty, false
	}
	flow := domain.Flow{}
	flow.Source, _ = netip.ParseAddr(in.Source)
	flow.Destination, _ = netip.ParseAddr(in.Destination)
	if !flow.Source.IsValid() || !flow.Destination.IsValid() || flow.Source.Is4In6() || flow.Destination.Is4In6() ||
		flow.Source.Zone() != "" || flow.Destination.Zone() != "" || flow.Source.BitLen() != flow.Destination.BitLen() {
		return empty, false
	}
	protocol, err := strconv.ParseUint(in.IpProtocol, 10, 8)
	if err != nil || strconv.FormatUint(protocol, 10) != in.IpProtocol || protocol == 1 && flow.Source.Is6() || protocol == 58 && flow.Source.Is4() {
		return empty, false
	}
	flow.Protocol = new(uint8(protocol))
	if protocol == 6 || protocol == 17 || protocol == 132 {
		port, err := strconv.ParseUint(in.DestinationPort, 10, 16)
		if err != nil || strconv.FormatUint(port, 10) != in.DestinationPort {
			return empty, false
		}
		flow.DestinationPort = new(uint16(port))
	} else if in.DestinationPort != "" {
		return empty, false
	}
	query.Flow = flow
	return query, true
}

func (s *Service) inspectTraffic(ctx context.Context, in *v1.InspectWorkTrafficRequest) (*v1.InspectWorkTrafficResponse, error) {
	traffic, valid := parseTrafficRequest(in)
	if !valid {
		return nil, invalid()
	}
	if s == nil {
		return nil, unavailable()
	}
	query, ok := s.query.(trafficQuery)
	if !ok || nilValue(query) {
		return nil, unavailable()
	}
	row, err := s.read(ctx, &v1.GetCommitWorkRequest{TenantId: in.TenantId, ResourceId: in.ResourceId, WorkId: in.WorkId},
		func(ctx context.Context, request controller.WorkQueryRequest) (controller.WorkRecord, error) {
			return query.GetTraffic(ctx, request, traffic)
		})
	if err != nil {
		return nil, err
	}
	if row.Traffic == nil {
		return nil, unavailable()
	}
	return workTrafficResponse(row, traffic), nil
}

func workTrafficResponse(row controller.WorkRecord, query compiler.PublishedTrafficQuery) *v1.InspectWorkTrafficResponse {
	t := row.Traffic
	out := &v1.InspectWorkTrafficResponse{Revision: row.Revision}
	for _, source := range t.Sources {
		out.Sources = append(out.Sources, &v1.WorkTrafficSource{SubjectId: source.SubjectID, IngressInterface: source.Interface, Prefix: source.Source.String()})
	}
	if t.Unavailable != "" {
		out.Evidence, out.EvidenceReason = "unknown", t.Unavailable
		return out
	}
	if !query.Flow.Destination.IsValid() {
		return out
	}
	e := t.Explanation
	if e.DomainAttribution == "membership-unobserved" {
		out.Evidence, out.EvidenceReason = "unknown", "dns-membership-unobserved"
		return out
	}
	out.Evidence, out.EvidenceReason, out.ObservedAt = trafficInstallationEvidence(row, query)
	if out.Evidence == "unknown" {
		return out
	}
	out.Disposition, out.Reason, out.RuleId, out.DefaultAction = string(e.Disposition), string(e.Reason), e.RuleID, e.Default
	out.EgressId, out.EgressInterface, out.EgressGateway, out.PlanHash = t.EgressID, t.EgressInterface, t.Gateway, row.PlanHash
	for _, rule := range e.NativeRules {
		out.NativeRules = append(out.NativeRules, fmt.Sprintf("%s %s/%s #%d", rule.Hook, rule.Table, rule.Chain, rule.RuleIndex))
	}
	if e.NativePFRule != nil {
		out.NativeRules = append(out.NativeRules, "PF "+e.NativePFRule.UUID)
	}
	for _, input := range e.Inputs.Snapshots {
		out.InputDigests = append(out.InputDigests, string(input.Kind)+" "+input.Digest)
	}
	return out
}

func trafficInstallationEvidence(row controller.WorkRecord, q compiler.PublishedTrafficQuery) (evidence, reason, observedAt string) {
	classify := func(health domain.RoleBindingNativeHealth, at string) (string, string, string) {
		switch health {
		case domain.RoleBindingHealthFresh:
			return "verified", "", at
		case domain.RoleBindingHealthStale:
			return "published", "observation-expired", at
		case domain.RoleBindingHealthConflicted:
			return "unknown", "native-conflict", ""
		default:
			return "published", "not-observed", ""
		}
	}
	if install := row.Installation; install != nil {
		if install.DesiredRevision > row.Revision || install.Phase == domain.RoutedInstallSuperseded {
			return "published", "superseded", ""
		}
		for _, n := range install.Nodes {
			if n.NodeID != q.NodeID || n.NamespaceID != q.NamespaceID {
				continue
			}
			if n.Phase == domain.RoutedInstallConflicted {
				return "unknown", "native-conflict", ""
			}
			if install.DesiredRevision == row.Revision && n.Phase == domain.RoutedInstallConfirmed && n.ConfirmedRevision == row.Revision {
				return classify(n.NativeHealth, n.NativeObservedAt)
			}
		}
	}
	if binding := row.RoleBindingInstallation; binding != nil && binding.NodeID == q.NodeID && binding.NamespaceID == q.NamespaceID {
		if binding.DesiredRevision > row.Revision {
			return "published", "superseded", ""
		}
		if binding.DesiredRevision == row.Revision && binding.ConfirmedRevision == row.Revision {
			return classify(binding.NativeHealth, binding.NativeObservedAt)
		}
	}
	return "published", "not-observed", ""
}
