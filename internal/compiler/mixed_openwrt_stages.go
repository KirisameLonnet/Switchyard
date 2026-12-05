package compiler

import (
	"reflect"
	"slices"
	"strings"

	"switchyard/internal/domain"
)

func (c OpenWrtPolicyCapabilities) scope() RouteScope {
	return RouteScope{c.Model.NodeID, c.Model.NamespaceID}
}

func readStagedOpenWrtPolicies(tenant string, snapshot domain.Snapshot, policy domain.Policy, pins []MeshPathPin) ([]OpenWrtPolicyCapabilities, error) {
	data, err := decodeMixedMeshCapabilities(snapshot)
	if err != nil {
		return nil, err
	}
	if !validStagedOpenWrtPolicies(tenant, policy, pins, data.OpenWrt) {
		return nil, CompileDiagnostic{Code: "native-preparation-required", Field: "capabilities.openWrt",
			Details: "OpenWrt requires exact native preparation for the selected terminal exit and its return path"}
	}
	return data.OpenWrt, nil
}

func separateStagedOpenWrtNodes(release mixedRouteCompilationV2) bool {
	for _, plan := range release.OpenWrt {
		node := plan.Model.NodeID
		if slices.ContainsFunc(release.Linux, func(p LinuxStagedPlan) bool { return p.scope().NodeID == node }) ||
			slices.ContainsFunc(release.OPNsense, func(p OPNsenseStagedPlan) bool { return p.Native.NodeID == node }) {
			return false
		}
	}
	return true
}

func validStagedOpenWrtPolicy(tenant string, plan OpenWrtPolicyCapabilities) bool {
	if plan.Bootstrap != nil || plan.Model.NamespaceID != "root" || !validOpenWrtPolicyCapabilities(tenant, plan) {
		return false
	}
	if r := plan.PFRetirement; r != nil {
		scope := domain.NodeRecoveryScope{TenantID: tenant, NodeID: plan.Model.NodeID, NamespaceID: plan.Model.NamespaceID}
		p := plan.Preparation
		w := r.Withdrawal.Readback
		if r.Peer.Scope != scope || r.Peer.Activation == nil || !r.Protection.Readback.Valid() || !w.Valid() ||
			w.DefinitionsDigest != p.Expected.DefinitionsDigest || w.ForwardDigest != p.PriorForwardDigest ||
			w.ClassifierDigest != p.PriorClassifierDigest || w.ForwardJumpDigest != p.Expected.JumpDigest ||
			w.ClassifierJumpDigest != p.ClassifierJumpDigest || OpenWrtPolicyWithdrawsMesh(plan) {
			return false
		}
	}
	candidate := plan.Preparation.Candidate
	local := plan.MeshLocalActive
	if local == nil {
		return plan.MeshRetirementOf == "" && (len(candidate.Paths) != 0 || plan.Model.RemovalOf != "")
	}
	if plan.MeshLocalNeutral == nil || len(local.Program.Routing.ManagedSources) == 0 ||
		!retainsOpenWrtLocalCandidate(candidate, *local) {
		return false
	}
	i := plan.MeshLocalNeutral.Installation
	scope := domain.NodeRecoveryScope{TenantID: tenant, NodeID: plan.Model.NodeID, NamespaceID: plan.Model.NamespaceID}
	fragment, err := RenderOpenWrtPolicy(local.Program)
	if err != nil || policyDigest(fragment) != i.DefinitionsDigest || i.Scope() != scope ||
		i.SchemaVersion != domain.OpenWrtPolicyReceiptVersion || i.Permit.Platform != domain.InitialBlockOpenWrtPolicy ||
		i.Permit.ReleaseResourceID != domain.EnrolledPolicyTargetResourceID(scope) || plan.MeshLocalNeutral.Signature == "" {
		return false
	}
	if plan.MeshRetirementOf != "" {
		return validPathDigest(plan.MeshRetirementOf) && len(candidate.Paths) == len(local.Paths) &&
			len(candidate.Program.Routing.ManagedSources) == len(local.Program.Routing.ManagedSources)
	}
	return len(candidate.Paths) > len(local.Paths)
}

func OpenWrtPolicyWithdrawsMesh(plan OpenWrtPolicyCapabilities) bool {
	return plan.Model.RemovalOf != "" || plan.MeshRetirementOf != ""
}

func validStagedOpenWrtPolicies(tenant string, policy domain.Policy, pins []MeshPathPin, plans []OpenWrtPolicyCapabilities) bool {
	seen := map[string]bool{}
	for _, plan := range plans {
		if !validStagedOpenWrtPolicy(tenant, plan) || seen[plan.Model.NodeID] {
			return false
		}
		seen[plan.Model.NodeID] = true
		scope := plan.scope()
		if OpenWrtPolicyWithdrawsMesh(plan) {
			if slices.ContainsFunc(pins, func(pin MeshPathPin) bool {
				return slices.Contains(pin.Forward, scope) || slices.Contains(pin.Return, scope)
			}) {
				return false
			}
			continue
		}
		program, err := CompileOpenWrtMeshPolicyProgram(tenant, policy, plan.Model, plan.MeshLocalActive)
		if err != nil || !matchesOpenWrtMeshProgram(program, plan.Preparation.Candidate.Program) {
			return false
		}
		hits := make([]bool, len(program.Routing.Routes))
		start := plan.OpenWrtMeshFirstRoute()
		for i := range start {
			hits[i] = true
		}
		for _, pin := range pins {
			forward := slices.Index(pin.Forward, scope)
			reply := slices.Index(pin.Return, scope)
			if forward < 0 && reply < 0 {
				continue
			}
			matched := false
			for i := start; i < len(program.Routing.Routes); i++ {
				if matchesStagedOpenWrtRoute(plan.Preparation, i, pin, forward, reply) {
					hits[i], matched = true, true
				}
			}
			if !matched {
				return false
			}
		}
		if slices.Contains(hits, false) {
			return false
		}
	}
	return true
}

func matchesOpenWrtMeshProgram(want, prepared domain.OpenWrtPolicyProgram) bool {
	routes := slices.Clone(want.Routing.Routes)
	for i, route := range prepared.Routing.Routes {
		if i < len(routes) && (route.RuleID == "mesh-terminal" || strings.HasPrefix(route.RuleID, "mesh-terminal-")) &&
			route.Source == route.LastSource() && route.Destination == route.LastDestination() &&
			route.Transport != nil && route.Transport.First == route.Transport.Last {
			routes[i].RuleID = route.RuleID
		}
	}
	want.Routing.Routes = routes
	return reflect.DeepEqual(want, prepared)
}

func matchesStagedOpenWrtRoute(p domain.OpenWrtPolicyPreparation, i int, pin MeshPathPin, forward, reply int) bool {
	// Terminal activation depends on an earlier node's ingress protection.
	// The netifd lease proves a direct main-table return for this host pair.
	if pin.Terminal != RoutePlatformOpenWrt || pin.TerminalProof != p.RoutingDigest || forward < 1 || forward != len(pin.Forward)-1 || reply != 0 ||
		len(pin.ForwardNative) != len(pin.Forward) || len(pin.ReturnNative) != len(pin.Return) {
		return false
	}
	fwd, ret := pin.ForwardNative[forward], pin.ReturnNative[reply]
	path, route := p.Candidate.Paths[i], p.Candidate.Program.Routing.Routes[i]
	returnPrefix := path.Path.Reply.IPv4
	if pin.Source.Is6() {
		returnPrefix = path.Path.Reply.IPv6
	}
	return route.SubjectID == pin.SubjectID && route.EgressID == pin.EgressID &&
		route.Source == pin.Source && route.LastSource() == pin.Source &&
		route.Destination == pin.Destination && route.LastDestination() == pin.Destination &&
		path.IngressNetwork == fwd.Ingress && path.Path.EgressNetwork == fwd.Egress && route.Gateway == fwd.Gateway &&
		ret.Ingress == fwd.Egress && ret.Egress == fwd.Ingress && !ret.Gateway.IsValid() && returnPrefix == ret.Prefix
}
