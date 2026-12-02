package compiler

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/idna"

	"switchyard/internal/domain"
)

const MaxDNSPatternsPerGroup = 16384

var domainNameProfile = idna.New(idna.MapForLookup(), idna.BidiRule(), idna.VerifyDNSLength(true))
var dnsLabelSeparators = strings.NewReplacer("\u3002", ".", "\uff0e", ".", "\uff61", ".")

// NormalizeDNSName returns a lowercase A-label name without its root dot.
func NormalizeDNSName(raw string) (string, error) {
	if raw == "" || len(raw) > 1024 || !utf8.ValidString(raw) || strings.TrimSpace(raw) != raw {
		return "", fmt.Errorf("invalid DNS name")
	}
	raw = strings.TrimSuffix(dnsLabelSeparators.Replace(raw), ".")
	name, err := domainNameProfile.ToASCII(raw)
	name = strings.ToLower(name)
	if _, ipError := netip.ParseAddr(name); err != nil || name == "" || len(name) > 253 || ipError == nil {
		return "", fmt.Errorf("invalid DNS name")
	}
	for label := range strings.SplitSeq(name, ".") {
		if len(label) == 0 || len(label) > 63 {
			return "", fmt.Errorf("invalid DNS label length")
		}
	}
	return name, nil
}

// DNSDomainMatcher holds a normalized group and indexed label-boundary
// matching. Explicit exclusions always take priority within this group.
type DNSDomainMatcher struct {
	group   domain.DNSDomainGroup
	include map[domain.DNSDomainPattern]struct{}
	exclude map[domain.DNSDomainPattern]struct{}
}

func NewDNSDomainMatcher(group domain.DNSDomainGroup) (*DNSDomainMatcher, error) {
	if !validDNSGroupIdentity(group.Version) || len(group.Include) == 0 ||
		len(group.Exclude) > MaxDNSPatternsPerGroup || len(group.Include) > MaxDNSPatternsPerGroup-len(group.Exclude) || len(group.Sources) > MaxIPRuleSources {
		return nil, fmt.Errorf("invalid DNS group identity or pattern count")
	}
	include, err := normalizeDNSPatterns(group.Include)
	if err != nil {
		return nil, err
	}
	exclude, err := normalizeDNSPatterns(group.Exclude)
	if err != nil {
		return nil, err
	}
	group.Include, group.Exclude = include, exclude
	group.Sources = slices.Clone(group.Sources)
	slices.SortFunc(group.Sources, func(a, b domain.DNSDomainSourcePin) int { return cmp.Compare(a.SourceID, b.SourceID) })
	for i, pin := range group.Sources {
		if !validDNSDomainSourcePin(pin) || (i > 0 && group.Sources[i-1].SourceID == pin.SourceID) {
			return nil, fmt.Errorf("invalid or repeated DNS source version pin")
		}
	}
	claimed := group.Version.Digest
	group.Version.Digest = ""
	encoded, err := json.Marshal(group)
	if err != nil {
		return nil, err
	}
	hash := sha256.New()
	_, _ = hash.Write([]byte("switchyard.dns-domain-group.v1\x00"))
	_, _ = hash.Write(encoded)
	group.Version.Digest = hex.EncodeToString(hash.Sum(nil))
	if claimed != "" && claimed != group.Version.Digest {
		return nil, fmt.Errorf("DNS group does not match its pinned version")
	}
	return &DNSDomainMatcher{group: group, include: dnsPatternIndex(include), exclude: dnsPatternIndex(exclude)}, nil
}

func (m *DNSDomainMatcher) Group() domain.DNSDomainGroup {
	group := m.group
	group.Include = slices.Clone(group.Include)
	group.Exclude = slices.Clone(group.Exclude)
	group.Sources = slices.Clone(group.Sources)
	return group
}

func (m *DNSDomainMatcher) MatchesName(raw string) (bool, error) {
	name, err := NormalizeDNSName(raw)
	return err == nil && m.matchesCanonical(name), err
}

// ClassifyName evaluates the configured patterns without performing a lookup.
func (m *DNSDomainMatcher) ClassifyName(raw string) (string, string, error) {
	name, err := NormalizeDNSName(raw)
	if err != nil {
		return "", "", err
	}
	if !matchesDNSPattern(m.include, name) {
		return name, "outside", nil
	}
	if matchesDNSPattern(m.exclude, name) {
		return name, "excluded", nil
	}
	return name, "included", nil
}

func (m *DNSDomainMatcher) matchesCanonical(name string) bool {
	return matchesDNSPattern(m.include, name) && !matchesDNSPattern(m.exclude, name)
}

func matchesDNSPattern(patterns map[domain.DNSDomainPattern]struct{}, name string) bool {
	if _, ok := patterns[domain.DNSDomainPattern{Kind: domain.DNSExactName, Name: name}]; ok {
		return true
	}
	for {
		if _, ok := patterns[domain.DNSDomainPattern{Kind: domain.DNSSuffix, Name: name}]; ok {
			return true
		}
		_, rest, hasDot := strings.Cut(name, ".")
		if !hasDot {
			return false
		}
		name = rest
	}
}

func normalizeDNSPatterns(patterns []domain.DNSDomainPattern) ([]domain.DNSDomainPattern, error) {
	normalized := make([]domain.DNSDomainPattern, 0, len(patterns))
	for i, pattern := range patterns {
		if pattern.Kind != domain.DNSExactName && pattern.Kind != domain.DNSSuffix {
			return nil, fmt.Errorf("DNS pattern %d has an unsupported match type", i+1)
		}
		name, err := NormalizeDNSName(pattern.Name)
		if err != nil {
			return nil, fmt.Errorf("DNS pattern %d: %w", i+1, err)
		}
		normalized = append(normalized, domain.DNSDomainPattern{Kind: pattern.Kind, Name: name})
	}
	slices.SortFunc(normalized, func(a, b domain.DNSDomainPattern) int {
		return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Name, b.Name))
	})
	return slices.Compact(normalized), nil
}

func dnsPatternIndex(patterns []domain.DNSDomainPattern) map[domain.DNSDomainPattern]struct{} {
	index := make(map[domain.DNSDomainPattern]struct{}, len(patterns))
	for _, pattern := range patterns {
		index[pattern] = struct{}{}
	}
	return index
}

func validDNSGroupIdentity(version domain.DNSGroupVersion) bool {
	return validPlanID(version.TenantID) && validPlanID(version.LibraryID) && validPlanID(version.GroupID) && version.Revision != 0
}

func validDNSGroupVersion(version domain.DNSGroupVersion) bool {
	return validDNSGroupIdentity(version) && validPathDigest(version.Digest)
}
