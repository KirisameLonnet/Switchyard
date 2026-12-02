package compiler

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"switchyard/internal/domain"
)

const (
	DNSDomainListFormat = "domain-list.v1"
	DNSMosdnsListFormat = "mosdns-domain-list.v1"
)

// NormalizeDNSDomainSource verifies the pinned input and parses a complete
// list. The portable format uses exact bare names, exact:/suffix: directives
// and a leading ! for exceptions. The mosdns subset is deliberately limited
// to the explicit full: and domain: forms; other matcher types are rejected.
// Fetching, authorization and source-version persistence belong to the caller.
func NormalizeDNSDomainSource(tenant string, pin domain.DNSDomainSourcePin, raw []byte) (domain.DNSDomainSource, error) {
	var empty domain.DNSDomainSource
	if !validPlanID(tenant) || !validDNSDomainSourcePin(pin) || len(raw) == 0 || len(raw) > MaxIPRuleSourceBytes {
		return empty, fmt.Errorf("invalid DNS source metadata or file size")
	}
	digest := sha256.Sum256(raw)
	if hex.EncodeToString(digest[:]) != pin.UpstreamDigest {
		return empty, fmt.Errorf("DNS source checksum mismatch")
	}
	source := domain.DNSDomainSource{TenantID: tenant, Pin: pin}
	scanner := bufio.NewScanner(bytes.NewReader(bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})))
	scanner.Buffer(make([]byte, 256), 2048)
	for line := 1; scanner.Scan(); line++ {
		value, _, _ := strings.Cut(scanner.Text(), "#")
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if len(source.Include)+len(source.Exclude) == MaxDNSPatternsPerGroup {
			return empty, fmt.Errorf("DNS source exceeds pattern limit")
		}
		value, exclude := strings.CutPrefix(value, "!")
		kind, name, err := parseDNSListPattern(pin.Format, value, exclude)
		if err != nil {
			return empty, fmt.Errorf("DNS source line %d: %w", line, err)
		}
		pattern := domain.DNSDomainPattern{Kind: kind, Name: name}
		if exclude {
			source.Exclude = append(source.Exclude, pattern)
		} else {
			source.Include = append(source.Include, pattern)
		}
	}
	if scanner.Err() != nil || len(source.Include) == 0 {
		return empty, fmt.Errorf("DNS source has no usable inclusion list")
	}
	source.Include, _ = normalizeDNSPatterns(source.Include)
	source.Exclude, _ = normalizeDNSPatterns(source.Exclude)
	return source, nil
}

func parseDNSListPattern(format, value string, exclude bool) (domain.DNSDomainMatchKind, string, error) {
	label, name, prefixed := strings.Cut(value, ":")
	var kind domain.DNSDomainMatchKind
	switch {
	case format == DNSDomainListFormat && !prefixed:
		kind, name = domain.DNSExactName, label
	case format == DNSDomainListFormat && label == "exact", format == DNSMosdnsListFormat && !exclude && label == "full" && prefixed:
		kind = domain.DNSExactName
	case format == DNSDomainListFormat && label == "suffix", format == DNSMosdnsListFormat && !exclude && label == "domain" && prefixed:
		kind = domain.DNSSuffix
	default:
		return "", "", fmt.Errorf("unsupported DNS matcher")
	}
	canonical, err := NormalizeDNSName(name)
	return kind, canonical, err
}

func validDNSDomainSourcePin(pin domain.DNSDomainSourcePin) bool {
	return validPlanID(pin.SourceID) && validPlanID(pin.UpstreamVersion) && validPathDigest(pin.UpstreamDigest) &&
		(pin.Format == DNSDomainListFormat || pin.Format == DNSMosdnsListFormat)
}
