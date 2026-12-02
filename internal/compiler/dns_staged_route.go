package compiler

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"

	"switchyard/internal/domain"
)

// LinuxDNSSetIdentity binds a native name to the exact frozen identity.
func LinuxDNSSetIdentity(key domain.DNSAddressSetKey, table string) (name, digest string) {
	data, _ := json.Marshal(struct {
		Key   domain.DNSAddressSetKey
		Table string
	}{key, table})
	sum := sha256.Sum256(append([]byte("switchyard.dnsmasq-nftset.set.v1\x00"), data...))
	digest = hex.EncodeToString(sum[:])
	family := "4"
	if key.Family == domain.PathIPv6 {
		family = "6"
	}
	return "sy_dns" + family + "_" + digest[:24], digest
}

// EffectiveProgram adds the authorized DNS constraint to both native chains.
// The static policy window and proven path in Program are unchanged.
func (p LinuxStagedPlan) EffectiveProgram() domain.LinuxRoutedProgram {
	program := p.Program
	if p.DNS == nil {
		return program
	}
	program.Routes = slices.Clone(program.Routes)
	for i := range program.Routes {
		route := &program.Routes[i]
		for _, binding := range p.DNS.Routes {
			if binding.SubjectID == route.SubjectID && binding.RuleID == route.RuleID {
				family := domain.PathIPv4
				if route.Destination.Is6() {
					family = domain.PathIPv6
				}
				key := domain.DNSAddressSetKey{Resolver: p.DNS.Scope, Group: binding.Group, Family: family}
				route.DNSSet, _ = LinuxDNSSetIdentity(key, program.Prerouting.Table)
				break
			}
		}
	}
	return program
}

func (p LinuxStagedPlan) validDNS(tenant string) bool {
	dns := p.DNS
	if dns == nil {
		return true
	}
	node := domain.NodeRecoveryScope{TenantID: tenant, NodeID: p.Program.NodeID, NamespaceID: p.Program.NamespaceID}
	if !validDNSResolver(dns.Scope) || dns.Scope.Node != node || !validLinuxInterface(dns.IngressDevice) ||
		dns.TimeoutSeconds == 0 || dns.TimeoutSeconds > 86400 || len(dns.Groups) == 0 || len(dns.Groups) > domain.DNSRuntimeGroupLimit ||
		len(dns.Routes) == 0 || len(dns.Routes) > len(p.Program.Routes) ||
		p.Program.Forwarding.Table != p.Program.Prerouting.Table || !p.Program.GuardNextHop {
		return false
	}
	remaining := make(map[domain.DNSGroupVersion]bool, len(dns.Groups))
	for _, group := range dns.Groups {
		matcher, err := NewDNSDomainMatcher(group)
		if err != nil || !validDNSGroupVersion(group.Version) || group.Version.TenantID != tenant ||
			matcher.Group().Version != group.Version || remaining[group.Version] ||
			slices.ContainsFunc(group.Include, nonSuffixDNSPattern) || slices.ContainsFunc(group.Exclude, nonSuffixDNSPattern) {
			return false
		}
		remaining[group.Version] = true
	}
	seen := map[[2]string]bool{}
	for _, binding := range dns.Routes {
		key := [2]string{binding.SubjectID, binding.RuleID}
		if _, exists := remaining[binding.Group]; !exists || seen[key] {
			return false
		}
		bound := false
		for _, route := range p.Program.Routes {
			if route.SubjectID == binding.SubjectID && route.RuleID == binding.RuleID {
				if route.Ingress != dns.IngressDevice {
					return false
				}
				bound = true
			}
		}
		if !bound {
			return false
		}
		seen[key] = true
		remaining[binding.Group] = false
	}
	for _, unused := range remaining {
		if unused {
			return false
		}
	}
	return true
}

func nonSuffixDNSPattern(pattern domain.DNSDomainPattern) bool {
	return pattern.Kind != domain.DNSSuffix
}

func stagedDNSCapabilitySchema() *intentJSONSchema {
	str := &intentJSONSchema{kind: intentString}
	number := &intentJSONSchema{kind: intentNumber}
	version := intentObjectSchema(map[string]intentJSONField{"tenantId": required(str), "libraryId": required(str), "groupId": required(str),
		"revision": required(str), "sha256": required(str)})
	pattern := intentObjectSchema(map[string]intentJSONField{"kind": required(str), "name": required(str)})
	source := intentObjectSchema(map[string]intentJSONField{"sourceId": required(str), "format": required(str),
		"upstreamVersion": required(str), "upstreamSha256": required(str)})
	group := intentObjectSchema(map[string]intentJSONField{"version": required(version), "include": required(arrayOf(pattern)),
		"exclude": optional(arrayOf(pattern)), "sources": optional(arrayOf(source))})
	binding := intentObjectSchema(map[string]intentJSONField{"subjectId": required(str), "ruleId": required(str), "group": required(version)})
	node := intentObjectSchema(map[string]intentJSONField{"tenantId": required(str), "nodeId": required(str), "namespaceId": required(str)})
	scope := intentObjectSchema(map[string]intentJSONField{"node": required(node), "ingressPointId": required(str), "resolverId": required(str),
		"generation": required(str)})
	return arrayOf(intentObjectSchema(map[string]intentJSONField{"scope": required(scope), "ingressDevice": required(str),
		"timeoutSeconds": required(number), "groups": required(arrayOf(group)), "routes": required(arrayOf(binding))}))
}
