package compiler

import (
	"net/netip"
	"reflect"
	"slices"
	"strconv"

	"switchyard/internal/domain"
)

func OpenWrtDNSPolicyDisplayName(inputs domain.CompilationInputs) string {
	var native OpenWrtPolicyCapabilities
	if !decodeCanonicalArtifact(inputs.Capabilities.Content, &native) || native.DNSResolver == nil ||
		!validOpenWrtPolicyCapabilities(inputs.TenantID, native) {
		return ""
	}
	return "OpenWrt 域名分流"
}

func effectiveOpenWrtDNSResolverProfile(baseline OpenWrtPolicyCapabilities) *domain.OpenWrtDNSResolverProfile {
	if baseline.DNSResolver != nil {
		return baseline.DNSResolver
	}
	if dns := baseline.Model.DNS; dns != nil && dns.Gate != nil {
		return &domain.OpenWrtDNSResolverProfile{
			Gate:             dns.Gate,
			Scope:            dns.Scope,
			IngressDevice:    dns.IngressDevice,
			ResponseSequence: dns.ResponseSequence,
			TimeoutSeconds:   dns.TimeoutSeconds,
		}
	}
	return nil
}

func validOpenWrtDNSResolverProfile(model OpenWrtPolicyModel, profile *domain.OpenWrtDNSResolverProfile) bool {
	if profile == nil {
		return true
	}
	if !ValidOpenWrtDNSGate(profile.Gate) || !validDNSResolver(profile.Scope) ||
		profile.Scope.Node != (domain.NodeRecoveryScope{TenantID: model.OwnerTenant, NodeID: model.NodeID, NamespaceID: model.NamespaceID}) ||
		!validLinuxInterface(profile.IngressDevice) || !validPlanID(profile.ResponseSequence) ||
		profile.TimeoutSeconds == 0 || profile.TimeoutSeconds > 86400 ||
		(len(model.Sources) == 0) != (model.RemovalOf != "") || len(model.Sources) > 64 ||
		slices.ContainsFunc(model.Sources, func(source domain.LinuxForwardBlock) bool {
			return profile.Gate == nil && source.Interface != profile.IngressDevice ||
				!(routeHost(source.Source) || profile.Gate != nil && routedUnicastPrefix(source.Source)) ||
				!source.Source.Addr().IsGlobalUnicast()
		}) {
		return false
	}
	return model.DNS == nil || model.DNS.Scope == profile.Scope && model.DNS.IngressDevice == profile.IngressDevice &&
		reflect.DeepEqual(model.DNS.Gate, profile.Gate) && model.DNS.ResponseSequence == profile.ResponseSequence && model.DNS.TimeoutSeconds == profile.TimeoutSeconds
}

func OpenWrtDNSPreparationReferences(inputs domain.CompilationInputs, candidate []byte) ([]domain.DNSGroupVersion, error) {
	var baseline OpenWrtPolicyCapabilities
	if !decodeCanonicalArtifact(inputs.Capabilities.Content, &baseline) || baseline.Model.RemovalOf != "" {
		return nil, nil
	}
	profile := effectiveOpenWrtDNSResolverProfile(baseline)
	if profile == nil {
		return nil, nil
	}
	analysis, err := preparationDraftAnalysis(inputs, candidate, 0)
	if err != nil {
		return nil, err
	}
	if len(analysis.DNSConditions) == 0 {
		return nil, nil
	}
	mixed := profile.Gate != nil && addressClassSetRequired(analysis.Resolved.Policy, len(baseline.Model.Sources))
	conditions, _, err := openWrtDNSConditionsFor(analysis, baseline.Model.NodeID, mixed)
	if err != nil || !validOpenWrtDNSResolverProfile(baseline.Model, profile) {
		return nil, openWrtDNSProfileError(baseline.Model.NodeID)
	}
	var groups []domain.DNSGroupVersion
	for _, condition := range conditions {
		if ref := condition.Groups[0]; !slices.Contains(groups, ref) {
			groups = append(groups, ref)
		}
	}
	return groups, nil
}

func OpenWrtDNSPreparationModel(job domain.PolicyPreparationJob, baseline OpenWrtPolicyCapabilities) (OpenWrtPolicyModel, error) {
	model := baseline.Model
	if job.OpenWrtDNSGroup == nil && model.DNS == nil {
		return model, nil
	}
	profile := effectiveOpenWrtDNSResolverProfile(baseline)
	analysis, err := preparationDraftAnalysis(job.Baseline, job.Candidate, job.BaseRevision)
	if err != nil {
		return OpenWrtPolicyModel{}, err
	}
	if analysis.OpenWrtDNSWithdrawn {
		if job.BaseRevision == 0 || job.OpenWrtDNSGroup != nil || model.DNS == nil || model.Scope == nil ||
			profile == nil || !validOpenWrtDNSResolverProfile(model, profile) || profile.Scope.Node != job.Scope {
			return OpenWrtPolicyModel{}, openWrtDNSProfileError(model.NodeID)
		}
		model.RemovalOf = OpenWrtPolicyProgramDigest(baseline.Preparation.Candidate.Program)
		model.Sources = []domain.LinuxForwardBlock{}
		model.Egresses = []OpenWrtPolicyEgress{}
		model.DNS = nil
		return model, nil
	}
	if job.OpenWrtDNSGroup == nil {
		return OpenWrtPolicyModel{}, openWrtDNSProfileError(model.NodeID)
	}
	mixed := profile != nil && profile.Gate != nil && addressClassSetRequired(analysis.Resolved.Policy, len(model.Sources))
	conditions, order, err := openWrtDNSConditionsFor(analysis, model.NodeID, mixed)
	if err != nil || profile == nil || model.RemovalOf != "" ||
		!validOpenWrtDNSResolverProfile(model, profile) || profile.Scope.Node != job.Scope {
		return OpenWrtPolicyModel{}, openWrtDNSProfileError(model.NodeID)
	}
	groups := append([]domain.DNSDomainGroup{*job.OpenWrtDNSGroup}, job.OpenWrtDNSAdditionalGroups...)
	for _, group := range groups {
		matcher, err := NewDNSDomainMatcher(group)
		if err != nil || !reflect.DeepEqual(group, matcher.Group()) {
			return OpenWrtPolicyModel{}, openWrtDNSProfileError(model.NodeID)
		}
	}
	networks := make([]netip.Prefix, 0, len(model.Sources))
	bindings := make([]domain.LinuxDNSBinding, 0, len(model.Sources)*len(conditions))
	seen := make(map[string]bool, len(model.Sources))
	for _, source := range model.Sources {
		networks = append(networks, source.Source)
		if !seen[source.SubjectID] {
			for _, condition := range conditions {
				bindings = append(bindings, domain.LinuxDNSBinding{SubjectID: source.SubjectID, RuleID: condition.RuleID, Group: condition.Groups[0]})
			}
			seen[source.SubjectID] = true
		}
	}
	var additional []domain.DNSDomainGroup
	if len(groups) > 1 {
		additional = groups[1:]
	}
	if len(order) == 0 {
		order = nil
	}
	model.DNS = &domain.OpenWrtDNSPolicy{Gate: profile.Gate, Scope: profile.Scope, IngressDevice: profile.IngressDevice, ResponseSequence: profile.ResponseSequence,
		TimeoutSeconds: profile.TimeoutSeconds, ClientNetworks: networks, Group: groups[0], Routes: bindings,
		AdditionalGroups: additional, RuleOrder: order}
	return model, ValidateOpenWrtDNSIntent(analysis, model)
}

func preparationDraftAnalysis(inputs domain.CompilationInputs, candidate []byte, revision uint64) (domain.IntentAnalysis, error) {
	pins, err := readCompileRuleSources(inputs.TenantID, inputs.Sources)
	if err != nil {
		return domain.IntentAnalysis{}, err
	}
	return analyzePolicyDraftSnapshot(inputs.TenantID, domain.Snapshot{Kind: domain.SnapshotIntent, Version: "prepared-" + strconv.FormatUint(revision, 10),
		Digest: policyDigest(candidate), Content: candidate}, pins)
}
