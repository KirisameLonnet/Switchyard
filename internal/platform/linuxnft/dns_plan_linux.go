//go:build linux

package linuxnft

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

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

var ErrLinuxDNSBinding = errors.New("Linux DNS resolver profile or nftables attachment is unavailable")
var ErrLinuxDNSDomainMatch = errors.New("native Dnsmasq nftset cannot match an exact domain")
var ErrLinuxDNSConflict = errors.New("Linux DNS configuration changed outside this operation")

const linuxDNSCapacity = 16384
const linuxDNSMaxConfig = 256 << 10

type LinuxDNSSet struct {
	Key     domain.DNSAddressSetKey
	Name    string
	Comment string
}

func (s LinuxDNSSet) addressType() string {
	if s.Key.Family == domain.PathIPv4 {
		return "ipv4_addr"
	}
	return "ipv6_addr"
}

type LinuxDNSPlan struct {
	scope   domain.DNSResolverScope
	table   string
	timeout time.Duration
	include []byte
	sets    []LinuxDNSSet
}

func (p LinuxDNSPlan) Include() []byte { return bytes.Clone(p.include) }
func (p LinuxDNSPlan) Table() string   { return p.table }

// Sets returns the versioned, policy-usable sets, excluding private discard
// sets used to represent exceptions in the native resolver.
func (p LinuxDNSPlan) Sets() []LinuxDNSSet {
	var owned []LinuxDNSSet
	for _, set := range p.sets {
		if set.Key.Group.GroupID != "" {
			owned = append(owned, set)
		}
	}
	return owned
}

// LinuxDNSUnboundInclude is the marker installed with an empty resolver
// profile by its owner. It allows first activation without taking ownership of
// an existing DNS fragment.
func LinuxDNSUnboundInclude(scope domain.DNSResolverScope) []byte {
	scope.Generation = 0
	return []byte("# switchyard:dnsmasq-nftset:v1:" + linuxDNSIdentity("resolver", scope) + "\n")
}

// WithdrawLinuxDNSPlan restores the owner-provisioned resolver marker at a
// successor generation. The installed sets remain until routing releases them.
func WithdrawLinuxDNSPlan(previous LinuxDNSPlan, generation uint64) (LinuxDNSPlan, error) {
	if len(previous.sets) == 0 || generation <= previous.scope.Generation {
		return LinuxDNSPlan{}, ErrLinuxDNSBinding
	}
	scope := previous.scope
	scope.Generation = generation
	return LinuxDNSPlan{scope: scope, table: previous.table, timeout: previous.timeout, include: LinuxDNSUnboundInclude(scope)}, nil
}

func CompileLinuxDNSPlan(scope domain.DNSResolverScope, table string, timeout time.Duration, groups []domain.DNSDomainGroup) (LinuxDNSPlan, error) {
	var empty LinuxDNSPlan
	nativeScope := domain.InventoryObservationScope{NodeRecoveryScope: scope.Node, IngressPointID: scope.IngressPointID}
	if !nativeScope.Valid() || !compiler.ValidDNSDomainGroupID(scope.ResolverID) || scope.Generation == 0 || !validName(table, 128) ||
		timeout < time.Second || timeout > 24*time.Hour || timeout%time.Second != 0 || len(groups) == 0 || len(groups) > domain.DNSRuntimeGroupLimit {
		return empty, ErrLinuxDNSBinding
	}
	result := LinuxDNSPlan{scope: scope, table: table, timeout: timeout}
	type selected struct {
		matcher *compiler.DNSDomainMatcher
		target  string
	}
	entries := make([]selected, 0, len(groups))
	boundaries := map[string]bool{}
	seen := map[domain.DNSGroupVersion]bool{}
	for _, group := range groups {
		matcher, err := compiler.NewDNSDomainMatcher(group)
		if err != nil || group.Version.Digest == "" || group.Version.TenantID != scope.Node.TenantID || seen[group.Version] {
			return empty, ErrLinuxDNSBinding
		}
		seen[group.Version] = true
		canonical := matcher.Group()
		for _, patterns := range [][]domain.DNSDomainPattern{canonical.Include, canonical.Exclude} {
			for _, pattern := range patterns {
				if pattern.Kind != domain.DNSSuffix {
					return empty, ErrLinuxDNSDomainMatch
				}
				boundaries[pattern.Name] = true
				if len(boundaries) > 4096 {
					return empty, ErrLinuxDNSBinding
				}
			}
		}
		entries = append(entries, selected{matcher, result.appendSets(canonical.Version)})
	}
	names := make([]string, 0, len(boundaries))
	for name := range boundaries {
		names = append(names, name)
	}
	slices.Sort(names)
	var include strings.Builder
	include.Write(LinuxDNSUnboundInclude(scope))
	var discarded string
	for _, name := range names {
		var targets []string
		for _, entry := range entries {
			if matched, _ := entry.matcher.MatchesName(name); matched {
				targets = append(targets, entry.target)
			}
		}
		if len(targets) == 0 {
			// Dnsmasq chooses only the longest suffix. A private pair of
			// non-policy sets consumes excluded subtrees without affecting DNS
			// answers or accidentally matching an enclosing positive group.
			if discarded == "" {
				discarded = result.appendSets(domain.DNSGroupVersion{})
			}
			targets = append(targets, discarded)
		}
		slices.Sort(targets)
		fmt.Fprintf(&include, "nftset=/%s/%s\n", name, strings.Join(targets, ","))
		if include.Len() > linuxDNSMaxConfig {
			return empty, ErrLinuxDNSBinding
		}
	}
	result.include = []byte(include.String())
	slices.SortFunc(result.sets, func(a, b LinuxDNSSet) int { return cmp.Compare(a.Name, b.Name) })
	return result, nil
}

func (p *LinuxDNSPlan) appendSets(group domain.DNSGroupVersion) string {
	var targets []string
	for _, family := range []domain.PathAddressFamily{domain.PathIPv4, domain.PathIPv6} {
		key := domain.DNSAddressSetKey{Resolver: p.scope, Group: group, Family: family}
		name, hash := compiler.LinuxDNSSetIdentity(key, p.table)
		digit := "4"
		if family == domain.PathIPv6 {
			digit = "6"
		}
		p.sets = append(p.sets, LinuxDNSSet{Key: key, Name: name, Comment: "switchyard:dns-set:v1:" + hash})
		targets = append(targets, digit+"#inet#"+p.table+"#"+name)
	}
	return strings.Join(targets, ",")
}

func (p LinuxDNSPlan) nftBatch() []byte {
	var batch strings.Builder
	for _, set := range p.sets {
		fmt.Fprintf(&batch, "create set inet %s %s { type %s; flags timeout; timeout %ds; size %d; comment %q; }\n",
			p.table, set.Name, set.addressType(), p.timeout/time.Second, linuxDNSCapacity, set.Comment)
	}
	return []byte(batch.String())
}

func linuxDNSIdentity(kind string, value any) string {
	data, _ := json.Marshal(value)
	return linuxDNSDigest(append([]byte("switchyard.dnsmasq-nftset."+kind+".v1\x00"), data...))
}

func linuxDNSDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
