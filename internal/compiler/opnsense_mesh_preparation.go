package compiler

import (
	"encoding/json"
	"net/netip"
	"reflect"
	"slices"

	"switchyard/internal/domain"
)

func OPNsenseMeshPreparationCandidate(scope domain.NodeRecoveryScope, input domain.OPNsenseMeshPreparation) ([]byte, error) {
	if !input.ValidFor(scope) || !ValidOPNsensePolicyPreparation(input.Prior) || input.Prior.Program.Model.DNSResolver != nil {
		return nil, domain.ErrPolicyPreparation
	}
	if input.Probe != nil {
		return json.Marshal(input.Probe)
	}
	return json.Marshal(input.Prior.Program)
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
	expected := old.Program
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
	return reflect.DeepEqual(p.Program, expected) && p.ExternalModelDigest == old.ExternalModelDigest &&
		p.NativeUnmanagedDigest == old.NativeUnmanagedDigest &&
		(p.GroupBeforeDigest == old.CandidateGroupDigest || p.GroupBeforeDigest == old.ProtectionGroupDigest)
}
