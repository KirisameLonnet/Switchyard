package opnsense

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

const dnsmasqPFConfig = "/usr/local/etc/dnsmasq.conf"
const dnsmasqPFIncludes = "/usr/local/etc/dnsmasq.conf.d/"
const dnsmasqPFMaxConfig = 256 << 10
const dnsmasqPFMaxGroups = 64
const dnsmasqPFMaxBoundaries = 4096

var ErrDnsmasqPF = errors.New("OPNsense Dnsmasq PF alias capability or provenance unavailable")
var ErrDnsmasqPFDomainMatch = errors.New("native Dnsmasq ipset cannot represent the requested domain matching")

// DnsmasqPFBinding refers to an existing resolver already bound to this one
// observed ingress device. Its installed listener and upstream are untouched.
type DnsmasqPFBinding struct {
	Scope         domain.DNSResolverScope
	IngressDevice string
	IdleTimeout   time.Duration
}

type DnsmasqPFAlias struct {
	Group       domain.DNSGroupVersion
	Name        string
	Description string
	IdleTimeout time.Duration
}

// DnsmasqPFPlan emits only native ipset directives. The owner must provision
// the named External aliases and activate the scoped include via OPNsense.
// Only a verified live read proves that side of the boundary has happened.
type DnsmasqPFPlan struct {
	binding    DnsmasqPFBinding
	fragment   []byte
	aliases    []DnsmasqPFAlias
	boundaries []string
	file       string
}

func (p DnsmasqPFPlan) Include() []byte           { return bytes.Clone(p.fragment) }
func (p DnsmasqPFPlan) IncludePath() string       { return dnsmasqPFIncludes + p.file }
func (p DnsmasqPFPlan) Aliases() []DnsmasqPFAlias { return slices.Clone(p.aliases) }

// CompileDnsmasqPFPlan translates suffix groups without changing independent
// group semantics. Dnsmasq selects only the most specific matching suffix,
// so each generated directive contains all aliases for that suffix. An exact
// match or an excluded subtree with no remaining target is unsupported.
func CompileDnsmasqPFPlan(binding DnsmasqPFBinding, groups []domain.DNSDomainGroup) (DnsmasqPFPlan, error) {
	var empty DnsmasqPFPlan
	if !validDnsmasqPFBinding(binding) || len(groups) > dnsmasqPFMaxGroups {
		return empty, ErrDnsmasqPF
	}
	id := binding.Scope
	id.Generation = 0
	base := dnsmasqPFIdentity("resolver", id)[:24]
	result := DnsmasqPFPlan{binding: binding, file: "sy_dns_" + base + ".conf"}
	type selected struct {
		matcher *compiler.DNSDomainMatcher
		alias   string
	}
	entries := make([]selected, 0, len(groups))
	seen := make(map[string]bool, len(groups))
	names := map[string]bool{}
	for _, group := range groups {
		matcher, err := compiler.NewDNSDomainMatcher(group)
		if err != nil || group.Version.Digest == "" || group.Version.TenantID != binding.Scope.Node.TenantID {
			return empty, ErrDnsmasqPF
		}
		canonical := matcher.Group()
		for _, patterns := range [][]domain.DNSDomainPattern{canonical.Include, canonical.Exclude} {
			for _, pattern := range patterns {
				if pattern.Kind != domain.DNSSuffix {
					return empty, ErrDnsmasqPFDomainMatch
				}
				names[pattern.Name] = true
				if len(names) > dnsmasqPFMaxBoundaries {
					return empty, ErrDnsmasqPF
				}
			}
		}
		key := struct {
			Scope domain.DNSResolverScope
			Group domain.DNSGroupVersion
		}{binding.Scope, canonical.Version}
		identity := dnsmasqPFIdentity("alias", key)
		alias := "sy_dns_" + identity[:24]
		if seen[alias] {
			return empty, ErrDnsmasqPF
		}
		seen[alias] = true
		entries = append(entries, selected{matcher, alias})
		result.aliases = append(result.aliases, DnsmasqPFAlias{Group: canonical.Version, Name: alias,
			Description: "switchyard:dns-alias:v1:" + identity, IdleTimeout: binding.IdleTimeout})
	}
	slices.SortFunc(result.aliases, func(a, b DnsmasqPFAlias) int { return cmp.Compare(a.Name, b.Name) })
	var boundaries []string
	for name := range names {
		boundaries = append(boundaries, name)
	}
	slices.Sort(boundaries)
	byDomain := make(map[string][]string, len(boundaries))
	for _, name := range boundaries {
		for _, entry := range entries {
			if matched, _ := entry.matcher.MatchesName(name); matched {
				byDomain[name] = append(byDomain[name], entry.alias)
			}
		}
	}
	var config strings.Builder
	fmt.Fprintf(&config, "# switchyard:dnsmasq-pf:v1:%s\n", base)
	for _, name := range boundaries {
		aliases := byDomain[name]
		if len(aliases) == 0 {
			if hasDnsmasqAncestorAlias(name, byDomain) {
				return empty, ErrDnsmasqPFDomainMatch
			}
			continue
		}
		slices.Sort(aliases)
		fmt.Fprintf(&config, "ipset=/%s/%s\n", name, strings.Join(aliases, ","))
		if config.Len() > dnsmasqPFMaxConfig {
			return empty, ErrDnsmasqPF
		}
		result.boundaries = append(result.boundaries, name)
	}
	result.fragment = []byte(config.String())
	return result, nil
}

func hasDnsmasqAncestorAlias(name string, byDomain map[string][]string) bool {
	for _, rest, hasParent := strings.Cut(name, "."); hasParent; _, rest, hasParent = strings.Cut(rest, ".") {
		if len(byDomain[rest]) != 0 {
			return true
		}
	}
	return false
}

func validDnsmasqPFBinding(b DnsmasqPFBinding) bool {
	s := b.Scope
	return s.Generation != 0 && dnsmasqPFID(s.Node.TenantID) && dnsmasqPFID(s.Node.NodeID) && dnsmasqPFID(s.Node.NamespaceID) &&
		dnsmasqPFID(s.IngressPointID) && dnsmasqPFID(s.ResolverID) && validGateway(b.IngressDevice) && b.IngressDevice != "lo0" &&
		b.IdleTimeout >= time.Minute && b.IdleTimeout <= 24*time.Hour && b.IdleTimeout%time.Second == 0
}

func dnsmasqPFID(s string) bool {
	return s != "" && len(s) <= 256 && strings.TrimSpace(s) == s && !strings.ContainsFunc(s, unicode.IsControl)
}

func dnsmasqPFIdentity(kind string, value any) string {
	encoded, _ := json.Marshal(value)
	return dnsmasqPFDigest(append([]byte("switchyard.dnsmasq-pf."+kind+".v1\x00"), encoded...))
}

func dnsmasqPFDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
