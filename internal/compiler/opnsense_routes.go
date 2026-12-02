package compiler

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"slices"

	"switchyard/internal/domain"
)

const (
	OPNsenseRouteInventorySchema    = "switchyard.compile-opnsense-inventory.v1"
	OPNsenseRouteCapabilitiesSchema = "switchyard.compile-opnsense-capabilities.v1"
	OPNsenseRouteReleaseCompiler    = "switchyard.opnsense-scoped.release.v1"
	OPNsenseRoutePlanSchema         = "switchyard.opnsense-scoped-plan.v1"
	opnsenseRoutingContext          = "fib-0"
)

type OPNsenseRouteCompilation struct {
	SchemaVersion string                  `json:"schemaVersion"`
	Inputs        domain.SnapshotManifest `json:"inputs"`
	IR            domain.ResolvedPolicy   `json:"ir"`
	NativePlans   []OPNsenseNativePlan    `json:"nativePlans"`
	Steps         []domain.NativePlanStep `json:"steps"`
	PlanHash      string                  `json:"planHash"`
}

type OPNsenseNativePlan struct {
	Policy             *domain.OPNsensePolicyPreparation `json:"policy,omitempty"`
	NodeID             string                            `json:"nodeId"`
	NamespaceID        string                            `json:"namespaceId"`
	ManagedIngress     []OPNsenseManagedIngress          `json:"managedIngress"`
	Routes             []OPNsensePlannedRoute            `json:"routes"`
	PrerequisiteScopes []RouteScope                      `json:"prerequisiteScopes,omitempty"`
}

func (p OPNsenseNativePlan) scope() RouteScope {
	return RouteScope{NodeID: p.NodeID, NamespaceID: p.NamespaceID}
}

// Installation must validate the default-deny boundary for these ingress
// identities independently of the gateway-only changes.
type OPNsenseManagedIngress struct {
	SubjectID string     `json:"subjectId"`
	Device    string     `json:"device"`
	Source    netip.Addr `json:"source"`
}

type OPNsensePlannedRoute struct {
	SubjectID  string                   `json:"subjectId"`
	RuleID     string                   `json:"ruleId"`
	Candidates []OPNsensePlannedGateway `json:"candidates"`
}

// Each candidate changes only the gateway on the pinned pass rule. The
// remaining fields are install preconditions and frozen path evidence.
type OPNsensePlannedGateway struct {
	EgressID       string                      `json:"egressId"`
	Evidence       domain.OPNsenseRuleEvidence `json:"evidence"`
	Path           domain.PathTraceResult      `json:"path"`
	MaxPacketBytes uint32                      `json:"maxPacketBytes"`
}

type opnsenseInventory struct {
	SchemaVersion string                `json:"schemaVersion"`
	Complete      bool                  `json:"complete"`
	Ingress       []compileIngress      `json:"ingress"`
	Witnesses     []opnsensePathWitness `json:"witnesses"`
}

type opnsensePathWitness struct {
	hostPathWitness
	NodeID string `json:"nodeId"`
}

type opnsenseCapabilitySnapshot struct {
	SchemaVersion string                   `json:"schemaVersion"`
	Nodes         []opnsenseNodeCapability `json:"nodes"`
}

type opnsenseNodeCapability struct {
	NodeID      string                `json:"nodeId"`
	NamespaceID string                `json:"namespaceId"`
	OwnerTenant string                `json:"ownerTenant"`
	Rules       []opnsenseRuleBinding `json:"rules"`
}

type opnsenseRuleBinding struct {
	SubjectID  string                     `json:"subjectId"`
	Candidates []opnsenseGatewayCandidate `json:"candidates"`
}

type opnsenseGatewayCandidate struct {
	EgressID string                      `json:"egressId"`
	Evidence domain.OPNsenseRuleEvidence `json:"evidence"`
}

type opnsenseSelector struct {
	device, subject, protocol string
	source, destination       netip.Addr
	port                      uint16
}

type opnsensePathKey struct {
	scope               compileNodeScope
	subject, egress     string
	source, destination netip.Addr
}

type opnsenseObservedPath struct {
	witness    hostPathWitness
	packet     domain.PathPacketContext
	meshOrigin *domain.InventoryOPNsensePath
}

type opnsenseObservations struct {
	ingresses map[compileNodeScope][]domain.LinuxForwardBlock
	rules     map[compileNodeScope]map[opnsenseSelector]opnsenseRuleBinding
	paths     map[opnsensePathKey]opnsenseObservedPath
}

func readOPNsenseObservations(tenant string, byKind map[domain.SnapshotKind]domain.Snapshot) (opnsenseObservations, error) {
	var empty opnsenseObservations
	var inventory opnsenseInventory
	if decodeBlockSnapshot(byKind[domain.SnapshotInventory], opnsenseInventorySchema(), &inventory) != nil ||
		inventory.SchemaVersion != OPNsenseRouteInventorySchema || !inventory.Complete || len(inventory.Witnesses) > maxPlanSteps {
		return empty, CompileDiagnostic{Code: "stale-input", Field: "inventory", Details: "complete OPNsense ingress and scoped path observations are required"}
	}
	var capabilities opnsenseCapabilitySnapshot
	if decodeBlockSnapshot(byKind[domain.SnapshotCapabilities], opnsenseCapabilitiesSchema(), &capabilities) != nil ||
		capabilities.SchemaVersion != OPNsenseRouteCapabilitiesSchema || len(capabilities.Nodes) == 0 || len(capabilities.Nodes) > maxPlanSteps/4 {
		return empty, pfCapabilityError("", "unknown or incomplete OPNsense capability snapshot")
	}
	ingress, err := blockClassifications(tenant, inventory.Ingress)
	if err != nil {
		return empty, err
	}
	out := opnsenseObservations{ingresses: ingress, rules: make(map[compileNodeScope]map[opnsenseSelector]opnsenseRuleBinding),
		paths: make(map[opnsensePathKey]opnsenseObservedPath)}
	nodes := make(map[string]bool)
	for _, node := range capabilities.Nodes {
		scope := compileNodeScope{node.NodeID, node.NamespaceID}
		if !validPlanID(node.NodeID) || !validPlanID(node.NamespaceID) || node.OwnerTenant != tenant || nodes[node.NodeID] ||
			len(node.Rules) == 0 || len(node.Rules) > maxHostRoutePairs || len(ingress[scope]) == 0 {
			return empty, pfCapabilityError(node.NodeID, "missing or conflicting OPNsense node and PF ownership")
		}
		rules, err := indexOPNsenseRules(node, ingress[scope])
		if err != nil {
			return empty, err
		}
		nodes[node.NodeID], out.rules[scope] = true, rules
	}
	if len(out.rules) != len(ingress) {
		return empty, pfCapabilityError("", "no verified PF scope for a managed ingress")
	}
	for _, record := range inventory.Witnesses {
		if err := out.recordPath(tenant, record); err != nil {
			return empty, err
		}
	}
	return out, nil
}

func pfCapabilityError(node, detail string) error {
	return CompileDiagnostic{Code: "unsupported-capability", NodeID: node, Field: "capabilities.nodes.rules", Details: detail}
}

func indexOPNsenseRules(node opnsenseNodeCapability, ingress []domain.LinuxForwardBlock) (map[opnsenseSelector]opnsenseRuleBinding, error) {
	rules := make(map[opnsenseSelector]opnsenseRuleBinding, len(node.Rules))
	uuids, positions := make(map[string]bool), make(map[uint32]bool)
	var ruleset string
	for _, binding := range node.Rules {
		if !validPlanID(binding.SubjectID) || len(binding.Candidates) == 0 || len(binding.Candidates) > maxStepDependencies {
			return nil, pfCapabilityError(node.NodeID, "native pass candidates are missing or outside the supported bound")
		}
		first := binding.Candidates[0].Evidence
		selector := selectorForPFRule(binding.SubjectID, first.Rule)
		_, duplicate := rules[selector]
		owned := slices.ContainsFunc(ingress, func(row domain.LinuxForwardBlock) bool {
			return row.SubjectID == binding.SubjectID && row.Interface == first.Rule.Device &&
				routeHost(row.Source) && row.Source.Addr() == first.Rule.Source
		})
		if !owned || duplicate || uuids[first.Rule.UUID] || positions[first.PFRulePosition] || ruleset != "" && first.PFRulesDigest != ruleset {
			return nil, pfCapabilityError(node.NodeID, "native rule selector, UUID, position, or PF ruleset is inconsistent with the lease")
		}
		seenEgress, seenGateway := make(map[string]bool), make(map[string]bool)
		for _, candidate := range binding.Candidates {
			if !validPlanID(candidate.EgressID) || seenEgress[candidate.EgressID] || seenGateway[candidate.Evidence.Rule.TargetGateway.Name] ||
				!candidate.Evidence.Valid() || !samePFObservation(first, candidate.Evidence) {
				return nil, pfCapabilityError(node.NodeID, "candidates do not share one exact native pass observation")
			}
			seenEgress[candidate.EgressID] = true
			seenGateway[candidate.Evidence.Rule.TargetGateway.Name] = true
		}
		ruleset = first.PFRulesDigest
		rules[selector], uuids[first.Rule.UUID], positions[first.PFRulePosition] = binding, true, true
	}
	return rules, nil
}

func samePFObservation(left, right domain.OPNsenseRuleEvidence) bool {
	left.Rule.TargetGateway = right.Rule.TargetGateway
	return left == right
}

func selectorForPFRule(subject string, rule domain.OPNsenseFilterRule) opnsenseSelector {
	return opnsenseSelector{device: rule.Device, subject: subject, protocol: rule.Protocol,
		source: rule.Source, destination: rule.Destination, port: rule.DestinationPort}
}

func (o opnsenseObservations) recordPath(tenant string, record opnsensePathWitness) error {
	path := record.Path
	scope := compileNodeScope{record.NodeID, record.NamespaceID}
	diagnostic := CompileDiagnostic{Code: "unreachable-path", NodeID: scope.node, Field: "inventory.witnesses",
		Details: "invalid, duplicate or out-of-scope OPNsense forwarding witness"}
	start, exists := startPathState(path.Trace.Forward)
	if !exists || path.Trace.TenantID != tenant || record.Regions == nil ||
		!path.Trace.Forward.Complete || !path.Trace.Return.Complete || !routeHost(path.IngressSourceRange) {
		return diagnostic
	}
	index := slices.IndexFunc(path.PacketContexts, func(packet domain.PathPacketContext) bool { return packet.ID == start.PacketContextID })
	if index < 0 {
		return diagnostic
	}
	packet := path.PacketContexts[index]
	key := opnsensePathKey{scope, record.SubjectID, record.EgressID, packet.Source, packet.Destination}
	if _, duplicate := o.paths[key]; duplicate || path.IngressSourceRange.Addr() != packet.Source ||
		!o.hasPathCandidate(key, path) {
		return diagnostic
	}
	if _, err := ValidatePathWitness(path); err != nil {
		diagnostic.Details = err.Error()
		return diagnostic
	}
	o.paths[key] = opnsenseObservedPath{witness: record.hostPathWitness, packet: packet}
	return nil
}

func (o opnsenseObservations) hasPathCandidate(key opnsensePathKey, path domain.PathWitnessInput) bool {
	for selector, binding := range o.rules[key.scope] {
		if selector.subject != key.subject || selector.source != key.source || selector.destination != key.destination {
			continue
		}
		for _, candidate := range binding.Candidates {
			if candidate.EgressID == key.egress && pathUsesPFRule(path, key.scope.node, candidate.Evidence.Rule) {
				return true
			}
		}
	}
	return false
}

func pathUsesPFRule(path domain.PathWitnessInput, node string, rule domain.OPNsenseFilterRule) bool {
	return forwardPathUsesPFRule(path, node, rule) && slices.ContainsFunc(path.Trace.Return.States, func(state domain.ForwardingState) bool {
		return state.NodeID == node && state.RoutingContextID == opnsenseRoutingContext &&
			slices.ContainsFunc(path.ReturnHops, func(hop domain.PathHopObservation) bool {
				return hop.Selection.StateID == state.ID && hop.Selection.OutgoingInterfaceID == rule.Device
			})
	})
}

func forwardPathUsesPFRule(path domain.PathWitnessInput, node string, rule domain.OPNsenseFilterRule) bool {
	for _, state := range path.Trace.Forward.States {
		if state.NodeID == node && state.RoutingContextID == opnsenseRoutingContext && state.IngressInterfaceID == rule.Device &&
			slices.ContainsFunc(path.PacketContexts, func(packet domain.PathPacketContext) bool {
				return packet.ID == state.PacketContextID && packet.Source == rule.Source && packet.Destination == rule.Destination
			}) &&
			slices.ContainsFunc(path.ForwardHops, func(hop domain.PathHopObservation) bool {
				return hop.Selection.StateID == state.ID && hop.Selection.OutgoingInterfaceID == rule.TargetGateway.Device &&
					hop.Gateway == rule.TargetGateway.NextHop
			}) {
			return true
		}
	}
	return false
}

func compileOPNsenseRoutes(tenant string, manifest domain.SnapshotManifest, byKind map[domain.SnapshotKind]domain.Snapshot,
	resolved domain.ResolvedPolicy,
) (OPNsenseRouteCompilation, error) {
	var empty OPNsenseRouteCompilation
	if manifest.CompilerVersion != OPNsenseRouteReleaseCompiler {
		return empty, pfCapabilityError("", "the OPNsense capability requires its bound compiler version")
	}
	observed, err := readOPNsenseObservations(tenant, byKind)
	if err != nil {
		return empty, err
	}
	if resolved.Policy.Default.Kind != domain.ActionBlock {
		return empty, CompileDiagnostic{Code: "unsupported-capability", Field: "intent.defaultAction", Details: "OPNsense scoped route changes require a blocked default"}
	}
	scopes := make([]compileNodeScope, 0, len(observed.rules))
	for scope := range observed.rules {
		scopes = append(scopes, scope)
	}
	slices.SortFunc(scopes, func(a, b compileNodeScope) int { return cmp.Compare(a.node, b.node) })
	result := OPNsenseRouteCompilation{SchemaVersion: OPNsenseRoutePlanSchema, Inputs: manifest, IR: resolved}
	var steps []domain.NativePlanStep
	classCount := 0
	for _, scope := range scopes {
		plan, err := observed.lower(scope, resolved.Policy, &classCount, nil)
		if err != nil {
			return empty, err
		}
		native, err := bindOPNsensePlan(plan)
		if err != nil {
			return empty, err
		}
		result.NativePlans = append(result.NativePlans, plan)
		steps = append(steps, native...)
	}
	ir, err := json.Marshal(resolved)
	if err != nil {
		return empty, ErrCompile
	}
	identity, err := BindNativePlan(tenant, manifest, ir, steps)
	if err != nil {
		return empty, err
	}
	result.Steps, result.PlanHash = identity.Steps, identity.Hash
	return result, nil
}

type selectedOPNsensePath func(domain.PathWitnessInput, domain.PathTraceResult, domain.OPNsenseFilterRule) error

func (o opnsenseObservations) lower(scope compileNodeScope, policy domain.Policy, classCount *int,
	selected selectedOPNsensePath,
) (OPNsenseNativePlan, error) {
	var empty OPNsenseNativePlan
	plan := OPNsenseNativePlan{NodeID: scope.node, NamespaceID: scope.namespace}
	rules := o.rules[scope]
	used := make(map[opnsenseSelector]bool, len(rules))
	for _, ingress := range o.ingresses[scope] {
		if !routeHost(ingress.Source) {
			return empty, pfCapabilityError(scope.node, "managed ingress needs an exact host identity")
		}
		firstRoute := len(plan.Routes)
		classes, err := ClassifyPolicyTraffic(policy, ingress.Source)
		if err != nil {
			return empty, err
		}
		*classCount += len(classes)
		if *classCount > maxImpactClasses {
			return empty, ErrPolicyClassLimit
		}
		for _, class := range classes {
			if class.Action == nil {
				return empty, pfCapabilityError(scope.node, "unknown policy classification: "+class.Diagnostic)
			}
			if class.Action.Kind == domain.ActionBlock {
				continue
			}
			rule, selector, err := o.lowerClass(scope, ingress, class, selected)
			if err != nil {
				return empty, err
			}
			if used[selector] {
				return empty, pfCapabilityError(scope.node, "duplicate policy class for native pass")
			}
			used[selector] = true
			plan.Routes = append(plan.Routes, rule)
		}
		if len(plan.Routes) == firstRoute {
			return empty, pfCapabilityError(scope.node, "a managed host needs a native pass or a supported native deny plan")
		}
		plan.ManagedIngress = append(plan.ManagedIngress, OPNsenseManagedIngress{ingress.SubjectID, ingress.Interface, ingress.Source.Addr()})
	}
	if len(used) != len(rules) {
		return empty, pfCapabilityError(scope.node, "an active managed pass is outside the selected policy; gateway changes cannot enforce an ACL change")
	}
	slices.SortFunc(plan.Routes, func(a, b OPNsensePlannedRoute) int {
		return cmp.Compare(a.Candidates[0].Evidence.PFRulePosition, b.Candidates[0].Evidence.PFRulePosition)
	})
	slices.SortFunc(plan.ManagedIngress, comparePFIngress)
	return plan, nil
}

func comparePFIngress(a, b OPNsenseManagedIngress) int {
	return cmp.Or(cmp.Compare(a.Device, b.Device), a.Source.Compare(b.Source))
}

func (o opnsenseObservations) lowerClass(scope compileNodeScope, ingress domain.LinuxForwardBlock, class PolicyTrafficClass,
	selected selectedOPNsensePath,
) (OPNsensePlannedRoute, opnsenseSelector, error) {
	var empty OPNsensePlannedRoute
	selector, exact := opnsenseClassSelector(ingress.Interface, ingress.SubjectID, class)
	if !exact {
		return empty, opnsenseSelector{}, pfCapabilityError(scope.node, "policy must match an exact ordered native TCP or UDP pass")
	}
	binding, matched := o.rules[scope][selector]
	if !matched {
		return empty, selector, pfCapabilityError(scope.node, "a routed policy class has no matching owned native rule")
	}
	result := OPNsensePlannedRoute{SubjectID: ingress.SubjectID, RuleID: class.RuleID}
	for _, egress := range slices.Concat([]string{class.Action.Egress}, class.Action.Alternatives) {
		index := slices.IndexFunc(binding.Candidates, func(candidate opnsenseGatewayCandidate) bool { return candidate.EgressID == egress })
		if index < 0 {
			return empty, selector, pfCapabilityError(scope.node, "no observed native gateway for a configured candidate")
		}
		candidate := binding.Candidates[index]
		path, found := o.paths[opnsensePathKey{scope, ingress.SubjectID, egress, selector.source, selector.destination}]
		diagnostic := CompileDiagnostic{Code: "unreachable-path", NodeID: scope.node, Field: "inventory.witnesses",
			Details: "a configured gateway lacks a matching forwarding and return witness"}
		if !found || !path.matchesRule(scope.node, candidate.Evidence.Rule) {
			return empty, selector, diagnostic
		}
		trace, err := ValidateClassPathWitness(class.PacketClass, path.witness.Path, *path.witness.Regions)
		if err != nil {
			diagnostic.Details = err.Error()
			return empty, selector, diagnostic
		}
		if selected != nil {
			if err := selected(path.witness.Path, trace, candidate.Evidence.Rule); err != nil {
				return empty, selector, err
			}
		}
		result.Candidates = append(result.Candidates, OPNsensePlannedGateway{
			EgressID: egress, Evidence: candidate.Evidence, Path: trace, MaxPacketBytes: path.packet.Length,
		})
	}
	return result, selector, nil
}

func (p opnsenseObservedPath) matchesRule(node string, rule domain.OPNsenseFilterRule) bool {
	if p.meshOrigin == nil {
		return pathUsesPFRule(p.witness.Path, node, rule)
	}
	return p.meshOrigin.Rule.Rule == rule && forwardPathUsesPFRule(p.witness.Path, node, rule)
}

func opnsenseClassSelector(device, subject string, class PolicyTrafficClass) (opnsenseSelector, bool) {
	if len(class.Protocols) != 1 || class.Ports == nil || class.Ports.First != class.Ports.Last ||
		class.Source.First != class.Source.Last || class.Destination.First != class.Destination.Last {
		return opnsenseSelector{}, false
	}
	var protocol string
	switch class.Protocols[0] {
	case 6:
		protocol = "tcp"
	case 17:
		protocol = "udp"
	default:
		return opnsenseSelector{}, false
	}
	return opnsenseSelector{device, subject, protocol, class.Source.First, class.Destination.First, class.Ports.First}, true
}

func bindOPNsensePlan(plan OPNsenseNativePlan) ([]domain.NativePlanStep, error) {
	if plan.Policy != nil {
		return nil, ErrInvalidPlan
	}
	raw, err := json.Marshal(plan)
	if err != nil {
		return nil, ErrCompile
	}
	artifact := sha256.Sum256(raw)
	stages := [...]domain.NativeStage{domain.PrepareEgress, domain.PrepareReturn, domain.ProtectIngress, domain.ActivateIngress}
	steps := make([]domain.NativePlanStep, 0, len(stages))
	var prepare []string
	for _, stage := range stages {
		id := opnsenseStepID(plan.scope(), stage)
		step := domain.NativePlanStep{ID: id, NodeID: plan.NodeID, Stage: stage, ArtifactDigest: hex.EncodeToString(artifact[:])}
		if stage == domain.ActivateIngress {
			step.Prerequisites = prepare
		} else {
			prepare = append(prepare, id)
		}
		steps = append(steps, step)
	}
	return steps, nil
}

func opnsenseStepID(scope RouteScope, stage domain.NativeStage) string {
	sum := sha256.Sum256([]byte(OPNsenseRoutePlanSchema + "\x00" + scope.NodeID + "\x00" + scope.NamespaceID + "\x00" + string(stage)))
	return hex.EncodeToString(sum[:])
}
