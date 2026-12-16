package etcd

import (
	"context"
	"sort"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
)

// The console reads one node's published selector groups and joins them with
// the merged signed switch evidence. This file only reads: the directive and
// observation protocol belong to icsm-1408, and nothing here writes intent.

// EgressHealthScope is one node and namespace the console may show.
type EgressHealthScope struct {
	TenantID    string
	NodeID      string
	NamespaceID string
	ResourceID  string
}

func (s EgressHealthScope) valid() bool {
	return s.TenantID != "" && s.NodeID != "" && s.NamespaceID != "" && s.ResourceID != ""
}

// NodeEgressHealth reads one node's published selector groups with their
// merged authorized status: the latest authorized switch or drift, the alerts,
// and the position each group currently carries. It never synthesizes health;
// a group with no signed observation shows no effective candidate.
func (s *Store) NodeEgressHealth(ctx context.Context, tenant, node, namespace, resource string) (domain.EgressHealthNode, error) {
	scope := EgressHealthScope{TenantID: tenant, NodeID: node, NamespaceID: namespace, ResourceID: resource}
	var empty domain.EgressHealthNode
	if s == nil || s.writer == nil || ctx == nil || !scope.valid() {
		return empty, domain.ErrEgressSwitch
	}
	nodeScope := domain.NodeRecoveryScope{TenantID: tenant, NodeID: node, NamespaceID: namespace}
	planHash, program, err := s.publishedEgressPlan(ctx, nodeScope)
	if err != nil {
		return empty, err
	}
	if len(program.Selectors) == 0 {
		return empty, nil
	}
	result := domain.EgressHealthNode{NodeID: node}
	group := domain.EgressHealthNamespace{NamespaceID: namespace}
	for _, selector := range program.Selectors {
		status, err := s.EgressSwitchGroupStatus(ctx, nodeScope, planHash, selector.ID)
		if err != nil {
			return empty, err
		}
		history, err := s.EgressSwitchHistory(ctx, nodeScope, planHash, selector.ID)
		if err != nil {
			return empty, err
		}
		view := consoleGroup(selector, planHash, status)
		for _, o := range history {
			view.Switches = append(view.Switches, domain.EgressHealthSwitch{At: o.ObservedAt, FromEgress: o.FromEgressID,
				ToEgress: o.ToEgressID, Blocked: o.Blocked, Gap: o.Gap, Reason: o.Reason, Mode: o.Mode, Evidence: o.Evidence})
		}
		group.Groups = append(group.Groups, view)
	}
	sort.Slice(group.Groups, func(i, j int) bool { return group.Groups[i].GroupID < group.Groups[j].GroupID })
	result.Namespaces = []domain.EgressHealthNamespace{group}
	return result, nil
}

// consoleGroup projects one group's merged status into the console view. The
// effective candidate and mode come from the node's own authorized observation;
// a managed block is shown as blocked, never as a candidate.
func consoleGroup(selector domain.LinuxSelectorGroup, planHash string, status EgressSwitchStatus) domain.EgressHealthGroup {
	view := domain.EgressHealthGroup{GroupID: selector.ID, PlanHash: planHash, Mode: domain.EgressSwitchAuto}
	observation := status.Observation.Observation
	if status.Authorized {
		view.Effective = observation.ToEgressID
		view.Blocked = observation.Blocked
		view.Mode = observation.Mode
		view.LastObservedAt = observation.ObservedAt
		view.Gap = observation.Gap
	}
	for _, candidate := range selector.Candidates {
		view.Egresses = append(view.Egresses, domain.EgressHealthEgress{EgressID: candidate.EgressID,
			Position: candidate.Position, Phase: statusPhase(status, candidate.EgressID)})
	}
	for _, alert := range status.Alerts {
		view.Alerts = append(view.Alerts, domain.EgressHealthAlert{At: alert.Alert.ObservedAt, Kind: alert.Alert.Kind,
			EgressID: alert.Alert.EgressID, Reason: alert.Alert.Reason})
	}
	if len(status.UnresolvedDrift) != 0 {
		c := status.UnresolvedDrift[0].Conflict
		for _, other := range status.UnresolvedDrift[1:] {
			if other.Conflict.Time().After(c.Time()) {
				c = other.Conflict
			}
		}
		view.Drift = &domain.EgressHealthDrift{ObservedAt: c.ObservedAt, ExpectedPosition: c.ExpectedPosition,
			ObservedPosition: c.ObservedPosition, ExpectedEgress: candidateAt(selector, c.ExpectedPosition),
			ObservedEgress: candidateAt(selector, c.ObservedPosition)}
	}
	return view
}

// statusPhase exposes the probe phase the last authorized switch recorded for
// one candidate. It is the only health evidence the merged observation carries;
// a candidate the last switch never mentioned has no phase.
func statusPhase(status EgressSwitchStatus, egress string) domain.EgressHealthPhase {
	if !status.Authorized {
		return ""
	}
	o := status.Observation.Observation
	if o.ToEgressID == egress {
		return o.Evidence.ToPhase
	}
	if o.FromEgressID == egress {
		return o.Evidence.FromPhase
	}
	return ""
}

func candidateAt(selector domain.LinuxSelectorGroup, position domain.SelectorPosition) string {
	if candidate, found := selector.CandidateOf(position); found {
		return candidate.EgressID
	}
	return ""
}

// PinPosition resolves the pin target from the published candidates: the
// operator names an egress, and only a candidate of this exact group and plan
// may be pinned. A member outside the group is refused, not guessed.
func (s *Store) PinPosition(ctx context.Context, tenant, node, namespace, planHash, group, egressID string) (domain.SelectorPosition, bool) {
	if s == nil || s.writer == nil || ctx == nil || len(planHash) != 64 || len(group) != 16 || egressID == "" {
		return 0, false
	}
	published, program, err := s.publishedEgressPlan(ctx, domain.NodeRecoveryScope{TenantID: tenant, NodeID: node, NamespaceID: namespace})
	if err != nil || published != planHash {
		return 0, false
	}
	selector, found := compilerSelector(program, group)
	if !found {
		return 0, false
	}
	for _, candidate := range selector.Candidates {
		if candidate.EgressID == egressID {
			return candidate.Position, true
		}
	}
	return 0, false
}

// GroupInPlan reports whether one published version still contains the named
// selector group. Limit and release name a group but no candidate, so they use
// this instead of Position: a directive for a version the node no longer
// publishes is refused rather than stored.
func (s *Store) GroupInPlan(ctx context.Context, tenant, node, namespace, planHash, group string) bool {
	if s == nil || s.writer == nil || ctx == nil || len(planHash) != 64 || len(group) != 16 {
		return false
	}
	published, program, err := s.publishedEgressPlan(ctx, domain.NodeRecoveryScope{TenantID: tenant, NodeID: node, NamespaceID: namespace})
	if err != nil || published != planHash {
		return false
	}
	_, found := compilerSelector(program, group)
	return found
}

func compilerSelector(program domain.LinuxRoutedProgram, group string) (domain.LinuxSelectorGroup, bool) {
	for _, selector := range program.Selectors {
		if selector.ID == group {
			return selector, true
		}
	}
	return domain.LinuxSelectorGroup{}, false
}

// publishedEgressPlan reads the plan currently published to a node, the one a
// directive must name.
func (s *Store) publishedEgressPlan(ctx context.Context, scope domain.NodeRecoveryScope) (string, domain.LinuxRoutedProgram, error) {
	if s.egressPlan != nil {
		return s.egressPlan(ctx, scope)
	}
	var empty domain.LinuxRoutedProgram
	key, _ := routedKeys(s.root, scope.TenantID, scope.NodeID, scope.NamespaceID, "")
	reply, err := s.txn(ctx).Then(clientv3.OpGet(key)).Commit()
	if err != nil {
		return "", empty, err
	}
	rows, err := transactionReads(reply.Responses, 1)
	if err != nil {
		return "", empty, err
	}
	if rows[0] == nil {
		return "", empty, nil
	}
	current, ok := decodeRoutedRecord(rows[0], scope.TenantID, scope.NodeID, scope.NamespaceID)
	if !ok {
		return "", empty, errEgressSwitchUnavailable
	}
	return current.Permit.PlanHash, current.Artifact.Plan.Program, nil
}
