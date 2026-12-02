package compiler

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"switchyard/internal/domain"
)

const OpenWrtDNSSetCapacity = 16384

// OpenWrtDNSSetIdentity uses the same name for the resolver output, the two
// packet chains and native readback. A new group or resolver generation uses
// new set names without affecting the existing interface or routing leases.
func OpenWrtDNSSetIdentity(key domain.DNSAddressSetKey) (name, digest string) {
	raw, _ := json.Marshal(key)
	sum := sha256.Sum256(append([]byte("switchyard.mosdns.set.v1\x00"), raw...))
	digest = hex.EncodeToString(sum[:])
	return "sy_dns_" + digest[:24], digest
}

func OpenWrtDNSSetDefinition(key domain.DNSAddressSetKey, timeout uint32) string {
	name, digest := OpenWrtDNSSetIdentity(key)
	addressType := "ipv4_addr"
	if key.Family == domain.PathIPv6 {
		addressType = "ipv6_addr"
	}
	return fmt.Sprintf("set %s { type %s; flags timeout; timeout %ds; size %d; comment %q; }\n",
		name, addressType, timeout, OpenWrtDNSSetCapacity, "switchyard:dns-set:"+digest)
}

// ValidateOpenWrtDNSIntent is the explicit first profile for a single
// DNS-gated route with a block default. Overlapping dynamic rules and
// fallback routes require a higher-order classifier and are rejected.
func ValidateOpenWrtDNSIntent(analysis domain.IntentAnalysis, model OpenWrtPolicyModel) error {
	if model.DNS == nil {
		return ValidateDNSPolicyTarget(analysis, OpenWrtPolicyReleaseCompiler, model.NodeID)
	}
	dns := model.DNS
	if !supportsFirstOpenWrtDNSRule(analysis) || analysis.DNSConditions[0].Groups[0] != dns.Group.Version ||
		dns.Scope.Node.TenantID != model.OwnerTenant ||
		len(dns.Routes) == 0 || slices.ContainsFunc(dns.Routes, func(binding domain.LinuxDNSBinding) bool {
		return binding.RuleID != analysis.DNSConditions[0].RuleID || binding.Group != dns.Group.Version
	}) {
		return openWrtDNSProfileError(model.NodeID)
	}
	return nil
}

func supportsFirstOpenWrtDNSRule(analysis domain.IntentAnalysis) bool {
	policy := analysis.Resolved.Policy
	return len(analysis.DNSConditions) == 1 && len(policy.Rules) == 1 && policy.Default != nil && policy.Default.Kind == domain.ActionBlock &&
		policy.Rules[0].Action.Kind == domain.ActionRoute && len(policy.Rules[0].Action.Alternatives) == 0 &&
		len(analysis.DNSConditions[0].Groups) == 1 && analysis.DNSConditions[0].RuleID == policy.Rules[0].ID
}

func openWrtDNSProfileError(node string) error {
	return CompileDiagnostic{Code: "unsupported-capability", Field: dnsPolicyTargetField, NodeID: node,
		Details: "this OpenWrt DNS profile supports one scoped domain route to one verified egress with a block default"}
}

func OpenWrtEffectiveRouting(p domain.OpenWrtPolicyProgram) (domain.LinuxRoutedProgram, error) {
	program := p.Routing
	if slices.ContainsFunc(program.Routes, func(route domain.LinuxRouteSelection) bool { return route.DNSSet != "" }) {
		return domain.LinuxRoutedProgram{}, ErrInvalidPlan
	}
	dns := p.DNS
	if dns == nil {
		return program, nil
	}
	matcher, err := NewDNSDomainMatcher(dns.Group)
	if err != nil || matcher.Group().Version != dns.Group.Version || dns.Group.Version.TenantID != dns.Scope.Node.TenantID ||
		!validDNSResolver(dns.Scope) || dns.Scope.Node.NodeID != program.NodeID || dns.Scope.Node.NamespaceID != program.NamespaceID ||
		!validLinuxInterface(dns.IngressDevice) || !validPlanID(dns.ResponseSequence) || dns.TimeoutSeconds == 0 || dns.TimeoutSeconds > 86400 ||
		len(dns.ClientNetworks) == 0 || len(dns.ClientNetworks) > 64 || len(dns.Routes) == 0 || len(program.Routes) == 0 {
		return domain.LinuxRoutedProgram{}, ErrInvalidPlan
	}
	networks := make(map[netip.Addr]bool, len(dns.ClientNetworks))
	for _, network := range dns.ClientNetworks {
		if !routeHost(network) || !network.Addr().IsGlobalUnicast() {
			return domain.LinuxRoutedProgram{}, ErrInvalidPlan
		}
		networks[network.Addr()] = false
	}
	if len(networks) != len(dns.ClientNetworks) {
		return domain.LinuxRoutedProgram{}, ErrInvalidPlan
	}
	bindings := make(map[[2]string]bool, len(dns.Routes))
	for _, binding := range dns.Routes {
		key := [2]string{binding.SubjectID, binding.RuleID}
		if !validPlanID(binding.SubjectID) || !validPlanID(binding.RuleID) || binding.Group != dns.Group.Version {
			return domain.LinuxRoutedProgram{}, ErrInvalidPlan
		}
		bindings[key] = false
	}
	if len(bindings) != len(dns.Routes) {
		return domain.LinuxRoutedProgram{}, ErrInvalidPlan
	}
	program.Routes = slices.Clone(program.Routes)
	for i := range program.Routes {
		route := &program.Routes[i]
		key := [2]string{route.SubjectID, route.RuleID}
		_, bound := bindings[key]
		_, source := networks[route.Source]
		if !bound || !source || route.Ingress != dns.IngressDevice || route.SourceLast.IsValid() {
			return domain.LinuxRoutedProgram{}, ErrInvalidPlan
		}
		bindings[key], networks[route.Source] = true, true
		family := domain.PathIPv4
		if route.Destination.Is6() {
			family = domain.PathIPv6
		}
		route.DNSSet, _ = OpenWrtDNSSetIdentity(domain.DNSAddressSetKey{Resolver: dns.Scope, Group: dns.Group.Version, Family: family})
	}
	for _, used := range bindings {
		if !used {
			return domain.LinuxRoutedProgram{}, ErrInvalidPlan
		}
	}
	for _, used := range networks {
		if !used {
			return domain.LinuxRoutedProgram{}, ErrInvalidPlan
		}
	}
	return program, nil
}

func ValidOpenWrtDNSPreparation(p domain.OpenWrtPolicyPreparation) bool {
	next, previous := p.Candidate.Program.DNS, p.Candidate.PreviousDNS
	if next == nil && previous == nil {
		return p.DNS == nil
	}
	if previous != nil {
		matcher, err := NewDNSDomainMatcher(previous.Group)
		if err != nil || matcher.Group().Version != previous.Group.Version ||
			previous.Scope.Node.TenantID != previous.Group.Version.TenantID ||
			!validDNSResolver(previous.Scope) || previous.Scope.Node.NodeID != p.Candidate.Program.Routing.NodeID ||
			previous.Scope.Node.NamespaceID != p.Candidate.Program.Routing.NamespaceID ||
			!validLinuxInterface(previous.IngressDevice) || previous.IngressDevice != p.Expected.L3Device ||
			!validPlanID(previous.ResponseSequence) || previous.TimeoutSeconds == 0 || previous.TimeoutSeconds > 86400 ||
			len(previous.ClientNetworks) == 0 || len(previous.ClientNetworks) > 64 ||
			next == nil && p.Candidate.Program.RemovalOf == "" {
			return false
		}
		if next != nil && (next.Scope != previous.Scope || next.IngressDevice != previous.IngressDevice ||
			next.ResponseSequence != previous.ResponseSequence || next.TimeoutSeconds != previous.TimeoutSeconds ||
			!slices.Equal(next.ClientNetworks, previous.ClientNetworks)) {
			return false
		}
	}
	return p.DNS != nil && ValidOpenWrtDNSConfigName(p.DNS.ConfigFilename) && validPathDigest(p.DNS.ConfigDigest) &&
		validPathDigest(p.DNS.OriginalDigest) && validPathDigest(p.DNS.CandidateDigest) &&
		(p.DNS.OriginalDigest != p.DNS.CandidateDigest || previous != nil && next != nil)
}

func ValidOpenWrtDNSConfigName(name string) bool {
	base, ok := strings.CutSuffix(name, ".yaml")
	if !ok {
		base, ok = strings.CutSuffix(name, ".yml")
	}
	return ok && base != "" && len(base) <= 96 && !strings.ContainsFunc(base, func(ch rune) bool {
		return !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '-' || ch == '_')
	})
}
