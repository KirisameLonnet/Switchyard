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

func validOpenWrtDNSResolverProfile(model OpenWrtPolicyModel, profile *domain.OpenWrtDNSResolverProfile) bool {
	if profile == nil {
		return true
	}
	if !validDNSResolver(profile.Scope) ||
		profile.Scope.Node != (domain.NodeRecoveryScope{TenantID: model.OwnerTenant, NodeID: model.NodeID, NamespaceID: model.NamespaceID}) ||
		!validLinuxInterface(profile.IngressDevice) || !validPlanID(profile.ResponseSequence) ||
		profile.TimeoutSeconds == 0 || profile.TimeoutSeconds > 86400 ||
		(len(model.Sources) == 0) != (model.RemovalOf != "") || len(model.Sources) > 64 ||
		slices.ContainsFunc(model.Sources, func(source domain.LinuxForwardBlock) bool {
			return source.Interface != profile.IngressDevice || !routeHost(source.Source) || !source.Source.Addr().IsGlobalUnicast()
		}) {
		return false
	}
	return model.DNS == nil || model.DNS.Scope == profile.Scope && model.DNS.IngressDevice == profile.IngressDevice &&
		model.DNS.ResponseSequence == profile.ResponseSequence && model.DNS.TimeoutSeconds == profile.TimeoutSeconds
}

func OpenWrtDNSPreparationReference(inputs domain.CompilationInputs, candidate []byte) (domain.DNSGroupVersion, error) {
	var baseline OpenWrtPolicyCapabilities
	if !decodeCanonicalArtifact(inputs.Capabilities.Content, &baseline) || baseline.DNSResolver == nil || baseline.Model.RemovalOf != "" {
		return domain.DNSGroupVersion{}, nil
	}
	analysis, err := preparationDraftAnalysis(inputs, candidate, 0)
	if err != nil {
		return domain.DNSGroupVersion{}, err
	}
	if len(analysis.DNSConditions) == 0 {
		return domain.DNSGroupVersion{}, nil
	}
	if !validOpenWrtDNSResolverProfile(baseline.Model, baseline.DNSResolver) || !supportsFirstOpenWrtDNSRule(analysis) {
		return domain.DNSGroupVersion{}, openWrtDNSProfileError(baseline.Model.NodeID)
	}
	return analysis.DNSConditions[0].Groups[0], nil
}

func OpenWrtDNSPreparationModel(job domain.PolicyPreparationJob, baseline OpenWrtPolicyCapabilities) (OpenWrtPolicyModel, error) {
	model := baseline.Model
	if job.OpenWrtDNSGroup == nil && model.DNS == nil {
		return model, nil
	}
	profile := baseline.DNSResolver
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
	group := *job.OpenWrtDNSGroup
	matcher, err := NewDNSDomainMatcher(group)
	if err != nil || !reflect.DeepEqual(group, matcher.Group()) || profile == nil || model.RemovalOf != "" ||
		!validOpenWrtDNSResolverProfile(model, profile) || !supportsFirstOpenWrtDNSRule(analysis) ||
		analysis.DNSConditions[0].Groups[0] != group.Version || profile.Scope.Node != job.Scope {
		return OpenWrtPolicyModel{}, openWrtDNSProfileError(model.NodeID)
	}
	networks := make([]netip.Prefix, 0, len(model.Sources))
	bindings := make([]domain.LinuxDNSBinding, 0, len(model.Sources))
	seen := make(map[string]bool, len(model.Sources))
	for _, source := range model.Sources {
		networks = append(networks, source.Source)
		if !seen[source.SubjectID] {
			bindings = append(bindings, domain.LinuxDNSBinding{SubjectID: source.SubjectID, RuleID: analysis.DNSConditions[0].RuleID, Group: group.Version})
			seen[source.SubjectID] = true
		}
	}
	model.DNS = &domain.OpenWrtDNSPolicy{Scope: profile.Scope, IngressDevice: profile.IngressDevice, ResponseSequence: profile.ResponseSequence,
		TimeoutSeconds: profile.TimeoutSeconds, ClientNetworks: networks, Group: group, Routes: bindings}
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
