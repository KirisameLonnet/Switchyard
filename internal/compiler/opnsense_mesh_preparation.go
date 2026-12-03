package compiler

import (
	"encoding/json"
	"net/netip"
	"reflect"
	"slices"

	"switchyard/internal/domain"
)

func OPNsenseMeshPreparationCandidate(scope domain.NodeRecoveryScope, input domain.OPNsenseMeshPreparation) ([]byte, error) {
	if !input.ValidFor(scope) || input.PolicyRevision != 0 &&
		(!ValidOPNsensePolicyPreparation(input.Prior) || input.Prior.Program.Model.DNSResolver != nil) {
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
	model := prior.Program.Model
	digest, neutral := OPNsensePolicyAnchorDigest(model.Lease, prior.OriginalRows)
	probe := *input.Probe
	if !ValidOPNsensePolicyPreparation(prior) || !neutral || digest != prior.GroupBeforeDigest ||
		model.TenantID != job.Scope.TenantID || model.NodeID != job.Scope.NodeID || model.NamespaceID != job.Scope.NamespaceID ||
		model.RemovalOf != "" || model.DNSResolver != nil || prior.DNS != nil || prior.WithdrawFrom != nil ||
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
	program, err := OPNsenseMeshProbeProgram(domain.OPNsensePolicyProgram{SchemaVersion: prior.Program.SchemaVersion, Model: model}, probe, exit)
	return prior, program, err
}

// OPNsenseMeshWithdrawalProgram projects the installed rules onto the
// remaining ingress identities. Rules keep their UUIDs and evaluation order.
func OPNsenseMeshWithdrawalProgram(prior domain.OPNsensePolicyProgram, sources []domain.OPNsensePolicySource) (domain.OPNsensePolicyProgram, error) {
	var empty domain.OPNsensePolicyProgram
	model := prior.Model
	if prior.SchemaVersion != domain.OPNsensePolicyVersion || !validOPNsensePolicyScope(model.TenantID, model) ||
		model.RemovalOf != "" || model.DNSResolver != nil || prior.DNS != nil ||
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
		return p.TransitionGroupDigest == ""
	}
	if p.Removal != nil || p.DNS != nil || !validPathDigest(p.TransitionGroupDigest) ||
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
		return source.SubjectID == probe.Source.SubjectID || source.Device == probe.Source.Device && source.Source == probe.Source.Source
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
		sealed, expected, err := ProjectInitialOPNsenseMesh(job)
		return err == nil && reflect.DeepEqual(p.Program, expected) && p.WithdrawFrom == nil && p.Removal == nil &&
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
	return reflect.DeepEqual(p.Program, expected) && reflect.DeepEqual(p.WithdrawFrom, predecessor) &&
		reflect.DeepEqual(p.Removal, removal) && p.ExternalModelDigest == old.ExternalModelDigest &&
		p.NativeUnmanagedDigest == old.NativeUnmanagedDigest &&
		(p.GroupBeforeDigest == old.CandidateGroupDigest || p.GroupBeforeDigest == old.ProtectionGroupDigest)
}

func neutralOPNsenseMeshPreparation(p domain.OPNsensePolicyPreparation) bool {
	digest, neutral := OPNsensePolicyAnchorDigest(p.Program.Model.Lease, p.OriginalRows)
	return neutral && digest == p.GroupBeforeDigest
}
