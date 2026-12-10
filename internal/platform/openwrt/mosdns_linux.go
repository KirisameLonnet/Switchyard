//go:build linux

package openwrt

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"gopkg.in/yaml.v3"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

const (
	mosDNSFragmentDirectory = "/etc/switchyard/mosdns.d/"
	mosDNSNativeTable       = "fw4"
	mosDNSSetCapacity       = compiler.OpenWrtDNSSetCapacity
	maxMosDNSGroups         = 64
	maxMosDNSClientNetworks = 64
)

var ErrMosDNSBinding = errors.New("OpenWrt mosdns binding or native capability is unavailable")

// MosDNSBinding pins an explicitly provisioned existing resolver response
// sequence. ClientNetworks are the non-overlapping ingress source prefixes as
// seen by that resolver. A shared forwarding resolver that obscures the source
// cannot be used to distinguish those ingresses.
type MosDNSBinding struct {
	Scope            domain.DNSResolverScope
	ResponseSequence string
	ClientNetworks   []netip.Prefix
	FixedTimeout     time.Duration
}

// MosDNSInclude identifies the only file and plugin tag this binding owns.
// The resolver owner provisions an exact include and an unconditional $tag
// operation in the existing response sequence, after resolution/cache and
// before returning the answer.
func MosDNSInclude(scope domain.DNSResolverScope) (path, tag string, err error) {
	if !validMosDNSScope(scope) {
		return "", "", ErrMosDNSBinding
	}
	scope.Generation = 0
	suffix := mosDNSIdentity("resolver", scope)[:24]
	return mosDNSFragmentDirectory + "sy_" + suffix + ".yaml", "sy_dns_" + suffix, nil
}

// MosDNSPlan contains a prepared include and matching set definitions. Native
// file replacement, set activation and resolver reload are separate operations.
type MosDNSPlan struct {
	fixedTimeout time.Duration
	configDigest string
	fragmentName string
	fragment     []byte
	sets         []MosDNSSet
}

type MosDNSSet struct {
	Key  domain.DNSAddressSetKey
	Name string
}

func (p MosDNSPlan) Include() []byte   { return bytes.Clone(p.fragment) }
func (p MosDNSPlan) Sets() []MosDNSSet { return slices.Clone(p.sets) }

// NFTDefinitions returns table-local declarations for the owned fw4 fragment.
// Existing rule execution remains responsible for applying the declarations.
func (p MosDNSPlan) NFTDefinitions() []byte {
	keys := make([]domain.DNSAddressSetKey, 0, len(p.sets))
	for _, set := range p.sets {
		keys = append(keys, set.Key)
	}
	return []byte(compiler.OpenWrtDNSSetDefinitions(keys, uint32(p.fixedTimeout/time.Second)))
}

// PrepareMosDNSPlan validates the observed resolver version and config and
// renders a declaration batch. An empty group list prepares a no-op include.
func PrepareMosDNSPlan(binding MosDNSBinding, version string, resolverConfig []byte, groups []domain.DNSDomainGroup) (MosDNSPlan, error) {
	var plan MosDNSPlan
	path, tag, err := MosDNSInclude(binding.Scope)
	if err != nil || !supportedMosDNSBuild(version) || !nativeIdentifier(binding.ResponseSequence) || binding.ResponseSequence == tag ||
		binding.FixedTimeout < time.Second || binding.FixedTimeout > 24*time.Hour || binding.FixedTimeout%time.Second != 0 || len(groups) > maxMosDNSGroups {
		return plan, ErrMosDNSBinding
	}
	clients, err := mosDNSClientMatch(binding.ClientNetworks)
	if err != nil {
		return plan, err
	}
	if err := verifyMosDNSHook(resolverConfig, path, binding.ResponseSequence, tag); err != nil {
		return plan, err
	}
	plugins, sets, err := buildMosDNSGroups(binding.Scope, groups, clients, tag)
	if err != nil {
		return plan, err
	}
	encoded, err := yaml.Marshal(mosDNSConfig{Plugins: plugins})
	if err != nil || len(encoded) > maxFW4Fragment {
		return plan, fmt.Errorf("%w: invalid or oversized resolver fragment", ErrMosDNSBinding)
	}
	return MosDNSPlan{fixedTimeout: binding.FixedTimeout, configDigest: observationDigest(resolverConfig),
		fragmentName: strings.TrimPrefix(path, mosDNSFragmentDirectory), fragment: encoded, sets: sets}, nil
}

var compatibleMosDNSBuild = regexp.MustCompile(`^v5\.3\.[0-9]+(?:-[0-9]+-g[0-9a-f]+)?$`)

func supportedMosDNSBuild(version string) bool {
	version = strings.TrimSpace(version)
	return compatibleMosDNSBuild.MatchString(version)
}

func validMosDNSScope(scope domain.DNSResolverScope) bool {
	return scope.Generation != 0 && nativeIdentifier(scope.Node.TenantID) && nativeIdentifier(scope.Node.NodeID) &&
		nativeIdentifier(scope.Node.NamespaceID) && nativeIdentifier(scope.IngressPointID) && nativeIdentifier(scope.ResolverID)
}

func mosDNSClientMatch(prefixes []netip.Prefix) (string, error) {
	if len(prefixes) == 0 || len(prefixes) > maxMosDNSClientNetworks {
		return "", fmt.Errorf("%w: ingress source prefixes are required", ErrMosDNSBinding)
	}
	parts := make([]string, 0, len(prefixes))
	for _, p := range prefixes {
		if !p.IsValid() || p != p.Masked() || p.Bits() == 0 || p.Addr().Is4In6() || !p.Addr().IsGlobalUnicast() {
			return "", fmt.Errorf("%w: invalid resolver-visible ingress source prefix", ErrMosDNSBinding)
		}
		parts = append(parts, p.String())
	}
	slices.Sort(parts)
	return "client_ip " + strings.Join(slices.Compact(parts), " "), nil
}

type mosDNSConfig struct {
	Include []string       `yaml:"include,omitempty"`
	Plugins []mosDNSPlugin `yaml:"plugins"`
}

type mosDNSPlugin struct {
	Tag  string `yaml:"tag"`
	Type string `yaml:"type"`
	Args any    `yaml:"args"`
}

type mosDNSDomainArgs struct {
	Expressions []string `yaml:"exps"`
}

type mosDNSRule struct {
	Matches []string `yaml:"matches,omitempty"`
	Exec    string   `yaml:"exec"`
}

func verifyMosDNSHook(raw []byte, path, sequence, tag string) error {
	var config mosDNSConfig
	if len(raw) == 0 || len(raw) > observationLimit || decodeMosDNSConfig(raw, &config) != nil {
		return fmt.Errorf("%w: invalid resolver configuration", ErrMosDNSBinding)
	}
	includes := 0
	for _, include := range config.Include {
		if include == path {
			includes++
		}
	}
	sequences, calls := 0, 0
	for _, p := range config.Plugins {
		if p.Tag == tag || strings.HasPrefix(p.Tag, tag+"_") {
			return fmt.Errorf("%w: existing resolver plugin uses a reserved name", ErrMosDNSBinding)
		}
		if p.Type != "sequence" || p.Tag != sequence {
			continue
		}
		sequences++
		raw, err := yaml.Marshal(p.Args)
		var rules []mosDNSRule
		if err != nil || yaml.Unmarshal(raw, &rules) != nil {
			return fmt.Errorf("%w: invalid resolver response sequence", ErrMosDNSBinding)
		}
		for _, rule := range rules {
			if strings.TrimSpace(rule.Exec) != "$"+tag {
				continue
			}
			if len(rule.Matches) != 0 {
				return fmt.Errorf("%w: resolver response hook must be unconditional", ErrMosDNSBinding)
			}
			calls++
		}
	}
	if includes != 1 || sequences != 1 || calls != 1 {
		return fmt.Errorf("%w: configured resolver include and response hook are required", ErrMosDNSBinding)
	}
	return nil
}

func decodeMosDNSConfig(raw []byte, target *mosDNSConfig) error {
	decoder := yaml.NewDecoder(bytes.NewReader(raw))
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); err != io.EOF {
		return errors.New("resolver config must have one YAML document")
	}
	return nil
}

func buildMosDNSGroups(scope domain.DNSResolverScope, groups []domain.DNSDomainGroup, clients, tag string) ([]mosDNSPlugin, []MosDNSSet, error) {
	normalized := make([]domain.DNSDomainGroup, 0, len(groups))
	patternBytes := 0
	for _, group := range groups {
		matcher, err := compiler.NewDNSDomainMatcher(group)
		if err != nil || group.Version.Digest == "" || group.Version.TenantID != scope.Node.TenantID {
			return nil, nil, fmt.Errorf("%w: invalid frozen DNS group for this tenant", ErrMosDNSBinding)
		}
		canonical := matcher.Group()
		for _, patterns := range [][]domain.DNSDomainPattern{canonical.Include, canonical.Exclude} {
			for _, pattern := range patterns {
				patternBytes += len(pattern.Name)
			}
		}
		if patternBytes > maxFW4Fragment {
			return nil, nil, fmt.Errorf("%w: oversized resolver fragment", ErrMosDNSBinding)
		}
		normalized = append(normalized, canonical)
	}
	slices.SortFunc(normalized, func(a, b domain.DNSDomainGroup) int {
		return strings.Compare(mosDNSIdentity("group", a.Version), mosDNSIdentity("group", b.Version))
	})
	var plugins []mosDNSPlugin
	var sets []MosDNSSet
	rules := make([]mosDNSRule, 0, 2*len(groups))
	seen := make(map[string]bool, 2*len(groups))
	for _, group := range normalized {
		groupTag := tag + "_" + mosDNSIdentity("group", group.Version)[:24]
		plugins = append(plugins, mosDNSDomains(groupTag+"_in", group.Include))
		if len(group.Exclude) != 0 {
			plugins = append(plugins, mosDNSDomains(groupTag+"_out", group.Exclude))
		}
		for _, family := range []domain.PathAddressFamily{domain.PathIPv4, domain.PathIPv6} {
			key := domain.DNSAddressSetKey{Resolver: scope, Group: group.Version, Family: family}
			name, _ := compiler.OpenWrtDNSSetIdentity(key)
			if seen[name] {
				return nil, nil, fmt.Errorf("%w: duplicate DNS address set", ErrMosDNSBinding)
			}
			seen[name] = true
			set := MosDNSSet{Key: key, Name: name}
			sets = append(sets, set)
			qtype, mask := "1", 32
			if family == domain.PathIPv6 {
				qtype, mask = "28", 128
			}
			matches := []string{clients, "qclass 1", "qtype " + qtype, "rcode 0", "has_wanted_ans", "qname $" + groupTag + "_in"}
			if len(group.Exclude) != 0 {
				matches = append(matches, "!qname $"+groupTag+"_out")
			}
			exec := fmt.Sprintf("nftset inet,%s,%s,%s,%d", mosDNSNativeTable, name, set.addressType(), mask)
			rules = append(rules, mosDNSRule{Matches: matches, Exec: exec})
		}
	}
	plugins = append(plugins, mosDNSPlugin{Tag: tag, Type: "sequence", Args: rules})
	return plugins, sets, nil
}

func mosDNSDomains(tag string, patterns []domain.DNSDomainPattern) mosDNSPlugin {
	expressions := make([]string, 0, len(patterns))
	for _, p := range patterns {
		prefix := "full:"
		if p.Kind == domain.DNSSuffix {
			prefix = "domain:"
		}
		expressions = append(expressions, prefix+p.Name)
	}
	return mosDNSPlugin{Tag: tag, Type: "domain_set", Args: mosDNSDomainArgs{Expressions: expressions}}
}

func mosDNSIdentity(kind string, value any) string {
	encoded, _ := json.Marshal(value)
	return observationDigest(append([]byte("switchyard.mosdns."+kind+".v1\x00"), encoded...))
}

func (s MosDNSSet) addressType() string {
	if s.Key.Family == domain.PathIPv4 {
		return "ipv4_addr"
	}
	return "ipv6_addr"
}

func (s MosDNSSet) comment() string {
	_, digest := compiler.OpenWrtDNSSetIdentity(s.Key)
	return "switchyard:dns-set:" + digest
}

// WriteMosDNSInclude replaces an already provisioned owned file only when the
// checked resolver config and previous fragment are unchanged. It never
// restarts a resolver, activates nftables, or edits native resolver config.
func WriteMosDNSInclude(plan MosDNSPlan, currentResolverConfig []byte, previousFragmentDigest string) error {
	if len(plan.fragment) == 0 || plan.configDigest != observationDigest(currentResolverConfig) || previousFragmentDigest == "" {
		return ErrMosDNSBinding
	}
	dir, err := openMosDNSFragmentDirectory()
	if err != nil {
		return err
	}
	defer dir.Close()
	before, _, err := readFW4Fragment(int(dir.Fd()), plan.fragmentName)
	if err != nil || previousFragmentDigest != observationDigest(before) {
		return fmt.Errorf("%w: resolver fragment was changed outside this operation", ErrMosDNSBinding)
	}
	return swapFW4Fragment(int(dir.Fd()), plan.fragmentName, before, plan.fragment)
}

func openMosDNSFragmentDirectory() (*os.File, error) {
	etc, err := unix.Open("/etc", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(etc)
	scope, err := openFW4Owned(etc, "switchyard", unix.S_IFDIR)
	if err != nil {
		return nil, err
	}
	defer scope.Close()
	return openFW4Owned(int(scope.Fd()), "mosdns.d", unix.S_IFDIR)
}

// ReadMosDNSVersion measures the executable of the running procd instance,
// never an unrelated package binary. Configuration and process identity must
// remain stable across the query.
func ReadMosDNSVersion(ctx context.Context) (string, error) {
	before, _, _, err := readRunningMosDNSConfig(ctx)
	if err != nil {
		return "", err
	}
	version, err := nativeQuery(ctx, "/proc/"+strconv.Itoa(before.ProcessID)+"/exe", "version")
	if err != nil {
		return "", errors.Join(ErrMosDNSBinding, err)
	}
	after, _, _, err := readRunningMosDNSConfig(ctx)
	result := strings.TrimSpace(string(version))
	if err != nil || before != after || !supportedMosDNSBuild(result) {
		return "", ErrMosDNSBinding
	}
	return result, nil
}
