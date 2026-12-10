package compiler

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"switchyard/internal/domain"
)

const IPRuleSourcesCompileSchema = "switchyard.compile-rule-sources.v2"
const IPRuleSourceFormat = "cidr-list.v1"

// MaxIPRuleSourcePrefixes is the per-source budget. A single list may hold
// the complete chnroutes-style table without being split.
const MaxIPRuleSourcePrefixes = 16384

// MaxIPRuleSourceTotalPrefixes bounds one snapshot. Several sources pinned
// into the same intent snapshot share this budget.
const MaxIPRuleSourceTotalPrefixes = 65536

const MaxIPRuleSources = 64
const MaxIPRuleSourceBytes = 8 << 20

// NormalizeIPRuleSource verifies and parses one complete text list. Its
// caller supplies the observed time and pinned metadata from operator input.
func NormalizeIPRuleSource(tenant string, source domain.IPRuleSourceVersion, raw []byte) (domain.IPRuleSourceVersion, error) {
	var empty domain.IPRuleSourceVersion
	if source.Format != IPRuleSourceFormat || len(raw) == 0 || len(raw) > MaxIPRuleSourceBytes {
		return empty, errors.New("unsupported or empty rule-source file")
	}
	digest := sha256.Sum256(raw)
	if hex.EncodeToString(digest[:]) != source.UpstreamDigest {
		return empty, errors.New("rule-source file checksum mismatch")
	}
	scanner := bufio.NewScanner(bytes.NewReader(bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})))
	scanner.Buffer(make([]byte, 512), 4096)
	entries := make(map[netip.Prefix]bool)
	for line := 1; scanner.Scan(); line++ {
		value, _, _ := strings.Cut(scanner.Text(), "#")
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			address, err := netip.ParseAddr(value)
			if err != nil || !validAddress(address) {
				return empty, fmt.Errorf("invalid rule-source address on line %d", line)
			}
			prefix = netip.PrefixFrom(address, address.BitLen())
		}
		if !validAddress(prefix.Addr()) {
			return empty, fmt.Errorf("unsupported rule-source address on line %d", line)
		}
		entries[prefix.Masked()] = true
		if len(entries) > MaxIPRuleSourcePrefixes {
			return empty, errors.New("rule-source prefix budget exceeded")
		}
	}
	if scanner.Err() != nil || len(entries) == 0 {
		return empty, errors.New("rule-source list is empty or unreadable")
	}
	source.Prefixes = make([]netip.Prefix, 0, len(entries))
	for prefix := range entries {
		source.Prefixes = append(source.Prefixes, prefix)
	}
	slices.SortFunc(source.Prefixes, netip.Prefix.Compare)
	if !VerifyIPRuleSourceSnapshot(tenant, domain.IPRuleSourceSnapshot{
		SchemaVersion: IPRuleSourcesCompileSchema, TenantID: tenant, Sources: []domain.IPRuleSourceVersion{source},
	}) {
		return empty, errors.New("invalid rule-source identity or attestation")
	}
	return source, nil
}

func readCompileRuleSources(tenant string, snapshot domain.Snapshot) ([]domain.IPRuleSourceVersion, error) {
	invalid := CompileDiagnostic{Code: "stale-input", Field: "sources", Details: "invalid or incomplete rule-source snapshot"}
	var header struct {
		SchemaVersion string `json:"schemaVersion"`
	}
	if json.Unmarshal(snapshot.Content, &header) != nil {
		return nil, invalid
	}
	switch header.SchemaVersion {
	case RuleSourcesCompileSchema:
		var legacy legacyRuleSources
		if decodeBlockSnapshot(snapshot, blockSourcesSchema(), &legacy) != nil || legacy.TenantID != tenant || len(legacy.Sources) != 0 {
			return nil, CompileDiagnostic{Code: "unsupported-capability", Field: "sources", Details: "legacy rule-source snapshot must be empty and scoped to this tenant"}
		}
		return nil, nil
	case IPRuleSourcesCompileSchema:
		var document domain.IPRuleSourceSnapshot
		if decodeBlockSnapshot(snapshot, ipRuleSourcesSchema(), &document) != nil || !VerifyIPRuleSourceSnapshot(tenant, document) {
			return nil, invalid
		}
		return document.Sources, nil
	default:
		return nil, CompileDiagnostic{Code: "unsupported-capability", Field: "sources", Details: "unknown rule-source snapshot format"}
	}
}

// VerifyIPRuleSourceSnapshot validates canonical ordering, uniqueness, bounds
// and the optional attestations supplied by the trusted importer.
func VerifyIPRuleSourceSnapshot(tenant string, document domain.IPRuleSourceSnapshot) bool {
	if document.SchemaVersion != IPRuleSourcesCompileSchema || !validPlanID(tenant) || document.TenantID != tenant ||
		document.Sources == nil || len(document.Sources) > MaxIPRuleSources {
		return false
	}
	groups := make(map[string]bool, len(document.Sources))
	var previous string
	total := 0
	for _, source := range document.Sources {
		imported, err := time.Parse(time.RFC3339, source.ImportedAt)
		if !validPlanID(source.SourceID) || source.SourceID <= previous || !validPlanID(source.GroupID) || groups[source.GroupID] ||
			source.Format != IPRuleSourceFormat || !validPlanID(source.UpstreamVersion) || !validPathDigest(source.UpstreamDigest) ||
			err != nil || imported.IsZero() || imported.UTC().Format(time.RFC3339) != source.ImportedAt ||
			len(source.Prefixes) == 0 || len(source.Prefixes) > MaxIPRuleSourcePrefixes ||
			total+len(source.Prefixes) > MaxIPRuleSourceTotalPrefixes ||
			!verifyIPRuleSourceAttestation(tenant, source) {
			return false
		}
		for i, prefix := range source.Prefixes {
			if !prefix.IsValid() || !validAddress(prefix.Addr()) || prefix != prefix.Masked() ||
				i > 0 && source.Prefixes[i-1].Compare(prefix) >= 0 {
				return false
			}
		}
		previous = source.SourceID
		groups[source.GroupID] = true
		total += len(source.Prefixes)
	}
	return true
}

// IPRuleSourceAttestation is the upstream signature payload. It binds the
// raw content digest and the corresponding complete normalized prefix set.
func IPRuleSourceAttestation(tenant string, source domain.IPRuleSourceVersion) []byte {
	fields := [6]string{tenant, source.SourceID, source.GroupID, source.Format, source.UpstreamVersion, source.UpstreamDigest}
	raw, _ := json.Marshal(struct {
		Identity [6]string      `json:"identity"`
		Prefixes []netip.Prefix `json:"prefixes"`
	}{fields, source.Prefixes})
	return append([]byte("switchyard.ip-rule-source.v1\x00"), raw...)
}

func verifyIPRuleSourceAttestation(tenant string, source domain.IPRuleSourceVersion) bool {
	if source.Signer == "" && source.Signature == "" {
		return true
	}
	public, publicErr := base64.RawURLEncoding.Strict().DecodeString(source.Signer)
	signature, signatureErr := base64.RawURLEncoding.Strict().DecodeString(source.Signature)
	return publicErr == nil && signatureErr == nil && len(public) == ed25519.PublicKeySize && len(signature) == ed25519.SignatureSize &&
		ed25519.Verify(public, IPRuleSourceAttestation(tenant, source), signature)
}

func checkIntentSourcePins(groups []domain.AddressGroup, sources []domain.IPRuleSourceVersion) error {
	if len(sources) == 0 {
		return nil
	}
	pins := make(map[string][]netip.Prefix, len(sources))
	for _, source := range sources {
		pins[source.GroupID] = source.Prefixes
	}
	for _, group := range groups {
		pinned, exists := pins[group.ID]
		if !exists {
			continue
		}
		if len(group.Members) != len(pinned) {
			return fmt.Errorf("address group %q does not match its frozen rule-source version", group.ID)
		}
		prefixes := make([]netip.Prefix, 0, len(group.Members))
		for _, member := range group.Members {
			if member.Group != nil {
				return fmt.Errorf("address group %q must contain its rule-source prefixes directly", group.ID)
			}
			prefixes = append(prefixes, member.Prefix.Masked())
		}
		slices.SortFunc(prefixes, netip.Prefix.Compare)
		if !slices.Equal(prefixes, pinned) {
			return fmt.Errorf("address group %q does not match its frozen rule-source version", group.ID)
		}
	}
	return nil
}

func ipRuleSourcesSchema() *intentJSONSchema {
	text := &intentJSONSchema{kind: intentString}
	source := intentObjectSchema(map[string]intentJSONField{
		"sourceId": required(text), "groupId": required(text), "format": required(text), "upstreamVersion": required(text),
		"upstreamSha256": required(text), "importedAt": required(text), "signer": optional(text), "signature": optional(text),
		"prefixes": required(arrayOf(text)),
	})
	return intentObjectSchema(map[string]intentJSONField{
		"schemaVersion": required(text), "tenantId": required(text), "sources": required(arrayOf(source)),
	})
}
