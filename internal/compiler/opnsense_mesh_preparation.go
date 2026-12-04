package compiler

import (
	"encoding/json"
	"net/netip"
	"reflect"
	"slices"

	"switchyard/internal/domain"
)

func OPNsenseMeshPreparationCandidate(scope domain.NodeRecoveryScope, input domain.OPNsenseMeshPreparation) ([]byte, error) {
	if !input.ValidFor(scope) || (input.PolicyRevision != 0 || input.InitialLocal != nil) &&
		!ValidOPNsensePolicyPreparation(input.Prior) {
		return nil, domain.ErrPolicyPreparation
	}
	if input.Probe != nil {
		return json.Marshal(input.Probe)
	}
	if len(input.WithdrawSources) != 0 {
		program, err := OPNsenseMeshWithdrawalProgram(input.Prior.Program, input.WithdrawSources)
		if err != nil {
			return nil, err
		}
		return json.Marshal(program)
	}
	return json.Marshal(input.Prior.Program)
}

// ValidateNewOPNsenseMeshDNSPreparation checks the resolver for a new signed
// DNS preparation request without changing verification of earlier reports.
func ValidateNewOPNsenseMeshDNSPreparation(job domain.PolicyPreparationJob) error {
	input := job.OPNsenseMesh
	if input == nil || input.DNS == nil {
		return nil
	}
	if input.PolicyRevision != 0 {
		return checkOPNsenseDNSAliasExpiry(input.Prior.Program.Model)
	}
	_, program, err := ProjectInitialOPNsenseMesh(job)
	if err != nil {
		return err
	}
	return checkOPNsenseDNSAliasExpiry(program.Model)
}

// ProjectInitialOPNsenseMesh derives one browser route from the sealed
// disabled anchor and the node's registered sources and gateways.
func ProjectInitialOPNsenseMesh(job domain.PolicyPreparationJob) (domain.OPNsensePolicyPreparation, domain.OPNsensePolicyProgram, error) {
	var blank domain.OPNsensePolicyPreparation
	var empty domain.OPNsensePolicyProgram
	input := job.OPNsenseMesh
	var template OPNsensePolicyCapabilities
	if input == nil || input.PolicyRevision != 0 || !input.ValidFor(job.Scope) ||
		!decodeCanonicalArtifact(job.Baseline.Capabilities.Content, &template) ||
		template.SchemaVersion != OPNsensePolicyCapabilitiesSchema {
		return blank, empty, domain.ErrPolicyPreparation
	}
	prior := template.Preparation
	if input.InitialTemplate != nil {
		if !reflect.DeepEqual(template.Preparation, input.Prior) {
			return blank, empty, domain.ErrPolicyPreparation
		}
		prior = *input.InitialTemplate
	}
	model := prior.Program.Model
	digest, neutral := OPNsensePolicyAnchorDigest(model.Lease, prior.OriginalRows)
	probe := *input.Probe
	if !ValidOPNsensePolicyPreparation(prior) || !neutral || digest != prior.GroupBeforeDigest ||
		model.TenantID != job.Scope.TenantID || model.NodeID != job.Scope.NodeID || model.NamespaceID != job.Scope.NamespaceID ||
		model.RemovalOf != "" || prior.DNS != nil || prior.WithdrawFrom != nil ||
		!slices.ContainsFunc(model.Sources, func(s domain.OPNsensePolicySource) bool {
			return s.Device == probe.Source.Device && s.InterfaceKey == probe.Source.InterfaceKey && s.Source == probe.Source.Source
		}) {
		return blank, empty, domain.ErrPolicyPreparation
	}
	var exit domain.OPNsensePolicyEgress
	for _, item := range model.Egresses {
		if probe.MatchesEgress(item) {
			if exit.ID != "" {
				return blank, empty, domain.ErrPolicyPreparation
			}
			exit = item
		}
	}
	if exit.ID == "" {
		return blank, empty, domain.ErrPolicyPreparation
	}
	model.Sources, model.Egresses = nil, nil
	base := domain.OPNsensePolicyProgram{SchemaVersion: prior.Program.SchemaVersion, Model: model}
	if input.InitialLocal != nil {
		base = input.Prior.Program
		old := base.Model
		if !ValidOPNsensePolicyPreparation(input.Prior) || old.Lease != model.Lease ||
			!reflect.DeepEqual(old.Scope, model.Scope) || !compatibleOPNsenseLocalResolver(old, model.DNSResolver) ||
			base.DNS != nil || input.Prior.DNS != nil {
			return blank, empty, domain.ErrPolicyPreparation
		}
		base.Model.DNSResolver = model.DNSResolver
		prior = input.Prior
	}
	program, err := OPNsenseMeshProbeProgram(base, probe, exit)
	if err == nil {
		program, err = BindOPNsenseMeshDNS(program, input.DNS)
	}
	return prior, program, err
}

// OPNsenseMeshDNSCondition chooses a domain predicate only for an exact
// packet class selected by the browser and the same logical exit.
func OPNsenseMeshDNSCondition(draft domain.Snapshot, path MeshRouteInput) (domain.DNSRuleCondition, error) {
	analysis, err := AnalyzePolicyDraftSnapshot(path.Request.TenantID, draft)
	if err != nil || len(analysis.DNSConditions) == 0 {
		return domain.DNSRuleCondition{}, err
	}
	class := path.Request.Class
	if len(class.Protocols) != 1 || class.Ports == nil || class.Ports.First != class.Ports.Last {
		return domain.DNSRuleCondition{}, ErrUnverifiedPath
	}
	protocol, port := uint8(class.Protocols[0]), class.Ports.First
	flow := domain.Flow{Source: class.Source.First, Destination: class.Destination.First, Protocol: &protocol, DestinationPort: &port}
	rules, err := orderedPolicyRules(analysis.Resolved.Policy)
	if err != nil {
		return domain.DNSRuleCondition{}, err
	}
	for _, rule := range rules {
		matched, err := matches(rule.Match, flow)
		if err != nil {
			return domain.DNSRuleCondition{}, err
		}
		if !matched {
			continue
		}
		for _, condition := range analysis.DNSConditions {
			if condition.RuleID != rule.ID {
				continue
			}
			if rule.Action.Kind != domain.ActionRoute || rule.Action.Egress != path.EgressID || len(condition.Groups) != 1 {
				return domain.DNSRuleCondition{}, ErrUnverifiedPath
			}
			return condition, nil
		}
		break
	}
	return domain.DNSRuleCondition{}, nil
}

// BindOPNsenseMeshDNS adds a native membership check without widening the
// exact route already verified by the mesh preparation.
func BindOPNsenseMeshDNS(program domain.OPNsensePolicyProgram, selected *domain.OPNsenseMeshDNSSelection) (domain.OPNsensePolicyProgram, error) {
	if selected == nil {
		return program, nil
	}
	model := program.Model
	if !ValidOPNsenseDNSResolver(model) || model.DNSResolver.Scope.IngressPointID != selected.IngressPointID {
		return domain.OPNsensePolicyProgram{}, domain.ErrPolicyPreparation
	}
	index := -1
	for i, r := range program.Rules {
		if r.Action != domain.ActionRoute || r.Device != model.DNSResolver.IngressDevice ||
			r.Source != netip.PrefixFrom(selected.Source, selected.Source.BitLen()) ||
			len(r.Destinations) != 1 || r.Destinations[0] != netip.PrefixFrom(selected.Destination, selected.Destination.BitLen()) ||
			r.Protocol == nil || *r.Protocol != selected.Protocol || r.Ports == nil || *r.Ports != (domain.PortRange{First: selected.Port, Last: selected.Port}) {
			continue
		}
		if index >= 0 {
			return domain.OPNsensePolicyProgram{}, domain.ErrPolicyPreparation
		}
		index = i
	}
	if index < 0 {
		return domain.OPNsensePolicyProgram{}, domain.ErrPolicyPreparation
	}
	selectedRule := program.Rules[index]
	sameSource := func(rule domain.OPNsensePolicyRule) bool {
		return rule.SubjectID == selectedRule.SubjectID && rule.Device == selectedRule.Device &&
			rule.InterfaceKey == selectedRule.InterfaceKey && rule.Source == selectedRule.Source
	}
	// The exact static probe only blocks the complement of its pass.
	// A DNS miss also needs an explicit default block within the pass's
	// destination range, so rebuild the default for this source.
	if slices.ContainsFunc(program.Rules, func(rule domain.OPNsensePolicyRule) bool {
		return sameSource(rule) && rule.Action != domain.ActionRoute && rule.RuleID != ""
	}) {
		return domain.OPNsensePolicyProgram{}, domain.ErrPolicyPreparation
	}
	fallbackModel := model
	fallbackModel.Sources = []domain.OPNsensePolicySource{{
		SubjectID: selectedRule.SubjectID, InterfaceKey: selectedRule.InterfaceKey, Device: selectedRule.Device, Source: selectedRule.Source,
	}}
	fallback, err := CompileOPNsensePolicyProgram(model.TenantID, domain.Policy{Default: &domain.Action{Kind: domain.ActionBlock}}, fallbackModel)
	if err != nil {
		return domain.OPNsensePolicyProgram{}, err
	}
	dns := &domain.OPNsenseDNSPolicy{ScopedMesh: true}
	resolvedGroups := make(map[domain.DNSGroupVersion]domain.DNSDomainGroup)
	if program.DNS != nil {
		dns.Conditions = slices.Clone(program.DNS.Conditions)
		for _, group := range program.DNS.Groups {
			resolvedGroups[group.Version] = group
		}
	}
	resolvedGroups[selected.Group.Version] = selected.Group
	position := slices.IndexFunc(dns.Conditions, func(c domain.DNSRuleCondition) bool { return c.RuleID == selected.RuleID })
	condition := domain.DNSRuleCondition{RuleID: selected.RuleID, Groups: []domain.DNSGroupVersion{selected.Group.Version}}
	if position < 0 {
		dns.Conditions = append(dns.Conditions, condition)
	} else {
		dns.Conditions[position] = condition
	}
	program.Rules = slices.Clone(program.Rules)
	program.Rules[index].RuleID = selected.RuleID
	program.Rules = slices.DeleteFunc(program.Rules, func(rule domain.OPNsensePolicyRule) bool {
		return sameSource(rule) && rule.Action == domain.ActionBlock
	})
	program.Rules = append(program.Rules, fallback.Rules...)
	for _, condition := range dns.Conditions {
		if len(condition.Groups) != 1 {
			return domain.OPNsensePolicyProgram{}, domain.ErrPolicyPreparation
		}
		group, ok := resolvedGroups[condition.Groups[0]]
		if !ok {
			return domain.OPNsensePolicyProgram{}, domain.ErrPolicyPreparation
		}
		if !slices.ContainsFunc(dns.Groups, func(g domain.DNSDomainGroup) bool { return g.Version == group.Version }) {
			dns.Groups = append(dns.Groups, group)
		}
		alias, _ := OPNsenseDNSAliasIdentity(model.DNSResolver.Scope, group.Version)
		for i := range program.Rules {
			if program.Rules[i].RuleID == condition.RuleID && program.Rules[i].Device == model.DNSResolver.IngressDevice {
				program.Rules[i].DNSAlias = alias
			}
		}
	}
	program.DNS = dns
	if !validOPNsenseDNSPolicy(model, dns) {
		return domain.OPNsensePolicyProgram{}, domain.ErrPolicyPreparation
	}
	return program, nil
}

// OPNsenseMeshWithdrawalProgram projects the installed rules onto the
// remaining ingress identities. Rules keep their UUIDs and evaluation order.
func OPNsenseMeshWithdrawalProgram(prior domain.OPNsensePolicyProgram, sources []domain.OPNsensePolicySource) (domain.OPNsensePolicyProgram, error) {
	var empty domain.OPNsensePolicyProgram
	model := prior.Model
	if prior.SchemaVersion != domain.OPNsensePolicyVersion || !validOPNsensePolicyScope(model.TenantID, model) ||
		model.RemovalOf != "" || prior.DNS != nil && !validOPNsenseDNSPolicy(model, prior.DNS) ||
		len(sources) == 0 || len(sources) > len(model.Sources) || len(prior.Rules) > MaxOPNsensePolicyRules ||
		len(RenderOPNsensePolicy(prior)) == 0 {
		return empty, domain.ErrPolicyPreparation
	}
	removed := make(map[domain.OPNsensePolicySource]bool, len(sources))
	for _, source := range sources {
		if removed[source] || !slices.Contains(model.Sources, source) {
			return empty, domain.ErrPolicyPreparation
		}
		removed[source] = true
	}
	if len(removed) == len(model.Sources) {
		model.Sources, model.Egresses = []domain.OPNsensePolicySource{}, []domain.OPNsensePolicyEgress{}
		model.RemovalOf = OPNsensePolicyProgramDigest(prior)
		return compileOPNsensePolicyRemoval(model.TenantID, model)
	}
	result := prior
	result.Model.Sources = slices.DeleteFunc(slices.Clone(model.Sources), func(source domain.OPNsensePolicySource) bool {
		return removed[source]
	})
	result.Rules = slices.DeleteFunc(slices.Clone(prior.Rules), func(rule domain.OPNsensePolicyRule) bool {
		return removed[domain.OPNsensePolicySource{SubjectID: rule.SubjectID, InterfaceKey: rule.InterfaceKey, Device: rule.Device, Source: rule.Source}]
	})
	if prior.DNS != nil {
		dns := *prior.DNS
		dns.Conditions = slices.DeleteFunc(slices.Clone(dns.Conditions), func(c domain.DNSRuleCondition) bool {
			return !slices.ContainsFunc(result.Rules, func(rule domain.OPNsensePolicyRule) bool {
				return rule.RuleID == c.RuleID && rule.DNSAlias != ""
			})
		})
		dns.Groups = slices.DeleteFunc(slices.Clone(dns.Groups), func(group domain.DNSDomainGroup) bool {
			return !slices.ContainsFunc(dns.Conditions, func(c domain.DNSRuleCondition) bool {
				return c.Groups[0] == group.Version
			})
		})
		if len(dns.Conditions) == 0 {
			result.DNS = nil
		} else {
			result.DNS = &dns
		}
	}
	result.Model.Egresses = slices.DeleteFunc(slices.Clone(model.Egresses), func(exit domain.OPNsensePolicyEgress) bool {
		return !slices.ContainsFunc(result.Rules, func(rule domain.OPNsensePolicyRule) bool {
			return rule.EgressID == exit.ID && rule.Gateway != nil && *rule.Gateway == exit.Gateway
		})
	})
	if len(result.Rules) == 0 || len(result.Rules) == len(prior.Rules) {
		return empty, domain.ErrPolicyPreparation
	}
	return result, nil
}

// OPNsenseMeshRemoval binds the neutral lease anchor to the installed
// predecessor. The anchor is already part of the signed native group.
func OPNsenseMeshRemoval(prior domain.OPNsensePolicyPreparation, candidate domain.OPNsensePolicyProgram) (domain.OPNsensePolicyRemoval, error) {
	var empty domain.OPNsensePolicyRemoval
	if !OPNsensePolicyRemovalMatches(candidate, prior.Program) {
		return empty, domain.ErrPolicyPreparation
	}
	anchor := ""
	for _, row := range prior.OriginalRows {
		if NeutralOPNsenseDevicePolicyAnchor(prior.Program.Model.Lease, []string{row}) {
			if anchor != "" {
				return empty, domain.ErrPolicyPreparation
			}
			anchor = row
		}
	}
	if anchor == "" {
		return empty, domain.ErrPolicyPreparation
	}
	return domain.OPNsensePolicyRemoval{Predecessor: prior.Program, AnchorRow: anchor}, nil
}

func validOPNsenseWithdrawalPreparation(p domain.OPNsensePolicyPreparation) bool {
	if p.WithdrawFrom == nil {
		return p.TransitionGroupDigest == "" || p.ContinuationProtection != nil && validPathDigest(p.TransitionGroupDigest)
	}
	if p.Removal != nil || !validPathDigest(p.TransitionGroupDigest) ||
		p.TransitionGroupDigest == p.ProtectionGroupDigest || p.TransitionGroupDigest == p.CandidateGroupDigest {
		return false
	}
	var removed []domain.OPNsensePolicySource
	for _, source := range p.WithdrawFrom.Model.Sources {
		if !slices.Contains(p.Program.Model.Sources, source) {
			removed = append(removed, source)
		}
	}
	expected, err := OPNsenseMeshWithdrawalProgram(*p.WithdrawFrom, removed)
	return err == nil && reflect.DeepEqual(expected, p.Program)
}

// OPNsenseMeshProbeProgram retains the installed rules and adds an exact
// pass for a separate source. It is a preflight candidate, not an assignment.
func OPNsenseMeshProbeProgram(prior domain.OPNsensePolicyProgram, probe domain.OPNsenseMeshProbe, exit domain.OPNsensePolicyEgress) (domain.OPNsensePolicyProgram, error) {
	var empty domain.OPNsensePolicyProgram
	if !probe.Valid() || !probe.MatchesEgress(exit) || slices.ContainsFunc(prior.Model.Sources, func(source domain.OPNsensePolicySource) bool {
		return OPNsensePolicySourcesOverlap(source, probe.Source)
	}) {
		return empty, domain.ErrPolicyPreparation
	}
	model := prior.Model
	model.RemovalOf = ""
	model.Sources = []domain.OPNsensePolicySource{probe.Source}
	model.Egresses = []domain.OPNsensePolicyEgress{exit}
	destination := netip.PrefixFrom(probe.Destination, probe.Destination.BitLen())
	exact := domain.Policy{Default: &domain.Action{Kind: domain.ActionBlock}, Rules: []domain.Rule{{
		ID: "mesh-probe", Order: 1, Action: domain.Action{Kind: domain.ActionRoute, Egress: exit.ID},
		Match: domain.Match{Destinations: []netip.Prefix{destination}, Protocols: []uint8{probe.Protocol},
			DestinationPorts: []domain.PortRange{{First: probe.Port, Last: probe.Port}}},
	}}}
	addition, err := CompileOPNsensePolicyProgram(model.TenantID, exact, model)
	if err != nil || !slices.ContainsFunc(addition.Rules, func(rule domain.OPNsensePolicyRule) bool {
		return rule.Action == domain.ActionRoute
	}) {
		return empty, domain.ErrPolicyPreparation
	}
	result := prior
	result.Model.RemovalOf = ""
	result.Model.Sources = append(slices.Clone(prior.Model.Sources), probe.Source)
	result.Model.Egresses = slices.Clone(prior.Model.Egresses)
	index := slices.IndexFunc(result.Model.Egresses, func(existing domain.OPNsensePolicyEgress) bool {
		return existing.ID == exit.ID && existing.Gateway.NextHop.BitLen() == exit.Gateway.NextHop.BitLen()
	})
	if index < 0 {
		result.Model.Egresses = append(result.Model.Egresses, exit)
	} else if result.Model.Egresses[index] != exit {
		return empty, domain.ErrPolicyPreparation
	}
	result.Rules = append(slices.Clone(prior.Rules), addition.Rules...)
	if len(result.Rules) > MaxOPNsensePolicyRules {
		return empty, domain.ErrPolicyPreparation
	}
	return result, nil
}

// OPNsensePolicySourcesOverlap compares the native selectors. Different
// logical identities do not separate packets arriving on the same interface.
func OPNsensePolicySourcesOverlap(a, b domain.OPNsensePolicySource) bool {
	return a.Device == b.Device && a.Source.Overlaps(b.Source)
}

func ValidateOPNsenseMeshPreparation(job domain.PolicyPreparationJob, raw []byte) bool {
	if job.OPNsenseMesh == nil {
		return false
	}
	var capability OPNsensePolicyCapabilities
	if !decodeCanonicalArtifact(raw, &capability) || !validMeshPFPreparation(job.Scope.TenantID, capability) {
		return false
	}
	p, old := capability.Preparation, job.OPNsenseMesh.Prior
	if job.OPNsenseMesh.PolicyRevision == 0 {
		if p.StagedLocal != nil {
			return false
		}
		sealed, expected, err := ProjectInitialOPNsenseMesh(job)
		if job.OPNsenseMesh.InitialLocal != nil {
			baseline := &domain.OPNsenseMeshLocalBaseline{Installation: *job.OPNsenseMesh.InitialLocal, Program: sealed.Program}
			return err == nil && reflect.DeepEqual(p.Program, expected) && reflect.DeepEqual(p.MeshLocal, baseline) &&
				p.WithdrawFrom == nil && p.Removal == nil && (p.DNS == nil || p.DNS.Previous == nil) &&
				p.GroupBeforeDigest == sealed.CandidateGroupDigest && p.ExternalModelDigest == sealed.ExternalModelDigest &&
				p.NativeUnmanagedDigest == sealed.NativeUnmanagedDigest
		}
		return err == nil && reflect.DeepEqual(p.Program, expected) && p.WithdrawFrom == nil && p.Removal == nil &&
			p.MeshLocal == nil && (p.DNS == nil || p.DNS.Previous == nil) &&
			sealed.SameNativeBaseline(p) && p.GroupBeforeDigest == sealed.GroupBeforeDigest &&
			p.ExternalModelDigest == sealed.ExternalModelDigest && p.NativeUnmanagedDigest == sealed.NativeUnmanagedDigest &&
			neutralOPNsenseMeshPreparation(p)
	}
	expected := old.Program
	var predecessor *domain.OPNsensePolicyProgram
	var removal *domain.OPNsensePolicyRemoval
	if probe := job.OPNsenseMesh.Probe; probe != nil {
		exits := p.Program.Model.Egresses
		i := slices.IndexFunc(exits, probe.MatchesEgress)
		if i < 0 {
			return false
		}
		var err error
		expected, err = OPNsenseMeshProbeProgram(old.Program, *probe, exits[i])
		if err != nil {
			return false
		}
	}
	if sources := job.OPNsenseMesh.WithdrawSources; len(sources) != 0 {
		var err error
		expected, err = OPNsenseMeshWithdrawalProgram(old.Program, sources)
		if err != nil {
			return false
		}
		if expected.Model.RemovalOf != "" {
			paired, err := OPNsenseMeshRemoval(old, expected)
			if err != nil {
				return false
			}
			removal = &paired
		} else {
			predecessor = &old.Program
		}
	}
	expected, err := BindOPNsenseMeshDNS(expected, job.OPNsenseMesh.DNS)
	if err != nil || p.DNS == nil && old.Program.DNS != nil ||
		p.DNS != nil && !reflect.DeepEqual(p.DNS.Previous, old.Program.DNS) {
		return false
	}
	return reflect.DeepEqual(p.Program, expected) && reflect.DeepEqual(p.WithdrawFrom, predecessor) &&
		reflect.DeepEqual(p.MeshLocal, old.MeshLocal) &&
		reflect.DeepEqual(p.StagedLocal, OPNsenseMeshStagedLocal(old, job.OPNsenseMesh.Predecessor)) &&
		reflect.DeepEqual(p.Removal, removal) && p.ExternalModelDigest == old.ExternalModelDigest &&
		p.NativeUnmanagedDigest == old.NativeUnmanagedDigest &&
		(p.GroupBeforeDigest == old.CandidateGroupDigest || p.GroupBeforeDigest == old.ProtectionGroupDigest)
}

func OPNsenseMeshStagedLocal(prior domain.OPNsensePolicyPreparation, proof domain.SignedRouteStageReceipt) *domain.OPNsenseStagedLocalBaseline {
	if previous := prior.ContinuationProtection; previous != nil &&
		proof.Receipt.Permit.Assignment.PFContinuation != (domain.PFRouteContinuation{}) {
		return &domain.OPNsenseStagedLocalBaseline{Proof: domain.StagedPFLocalProof{Activation: proof}, Program: previous.NextLocal}
	}
	return prior.StagedLocal
}

func validOPNsenseMeshLocal(p domain.OPNsensePolicyPreparation) bool {
	current := p.Program
	scope := domain.NodeRecoveryScope{TenantID: current.Model.TenantID, NodeID: current.Model.NodeID, NamespaceID: current.Model.NamespaceID}
	if p.MeshLocal != nil && (p.StagedLocal != nil || !p.MeshLocal.ValidFor(scope)) {
		return false
	}
	if staged := p.StagedLocal; staged != nil {
		proof := staged.Proof.Activation
		permit := proof.Receipt.Permit
		if p.ContinuationProtection != nil || !permit.Valid() || permit.Target.Scope != scope || permit.Target.Stage != domain.ActivateIngress ||
			proof.Signature == "" || proof.Receipt.FailureCode != "" || permit.Assignment.PFContinuation == (domain.PFRouteContinuation{}) {
			return false
		}
	}
	local := OPNsensePolicyLocalProgram(p)
	if local == nil {
		return true
	}
	if current.Model.Lease != local.Model.Lease ||
		!reflect.DeepEqual(current.Model.Scope, local.Model.Scope) || local.DNS != nil ||
		!compatibleOPNsenseLocalResolver(local.Model, current.Model.DNSResolver) {
		return false
	}
	if local.Model.RemovalOf == "" && len(RenderOPNsensePolicy(*local)) == 0 {
		return false
	}
	for _, source := range local.Model.Sources {
		matches := 0
		for _, candidate := range current.Model.Sources {
			if OPNsensePolicySourcesOverlap(source, candidate) {
				if candidate != source {
					return false
				}
				matches++
			}
		}
		if matches != 1 {
			return false
		}
	}
	retained := slices.DeleteFunc(slices.Clone(current.Rules), func(rule domain.OPNsensePolicyRule) bool {
		return !isOPNsenseLocalRule(*local, rule)
	})
	return slices.EqualFunc(local.Rules, retained, func(a, b domain.OPNsensePolicyRule) bool {
		return reflect.DeepEqual(a, b)
	})
}

func compatibleOPNsenseLocalResolver(local domain.OPNsensePolicyModel, declared *domain.OPNsenseDNSResolver) bool {
	if local.DNSResolver != nil || declared == nil {
		return reflect.DeepEqual(local.DNSResolver, declared)
	}
	return !slices.ContainsFunc(local.Sources, func(source domain.OPNsensePolicySource) bool {
		return source.Device == declared.IngressDevice
	})
}

func isOPNsenseLocalRule(local domain.OPNsensePolicyProgram, rule domain.OPNsensePolicyRule) bool {
	source := domain.OPNsensePolicySource{SubjectID: rule.SubjectID, InterfaceKey: rule.InterfaceKey, Device: rule.Device, Source: rule.Source}
	return slices.Contains(local.Model.Sources, source)
}

func neutralOPNsenseMeshPreparation(p domain.OPNsensePolicyPreparation) bool {
	digest, neutral := OPNsensePolicyAnchorDigest(p.Program.Model.Lease, p.OriginalRows)
	return neutral && digest == p.GroupBeforeDigest
}
