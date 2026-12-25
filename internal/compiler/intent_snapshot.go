package compiler

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"switchyard/internal/domain"
)

// IntentSnapshotSchemaVersion identifies the restricted internal JSON format.
// It is not a public API or the version of the caller's snapshot instance.
const IntentSnapshotSchemaVersion = "switchyard.intent.v1"

// Limits apply before the existing policy/group expansion work limits. A
// snapshot may carry several pinned rule-source prefix lists, so the byte and
// token budgets are sized for the maximum prefix total, not one small list.
const (
	MaxIntentSnapshotBytes = 8 << 20
	MaxIntentJSONTokens    = 1 << 20
	MaxIntentJSONDepth     = 32
)

// AnalyzeIntentSnapshot checks the SHA-256 of a private copy of the supplied
// bytes, strictly decodes those same bytes, verifies the document's tenant
// against expectedTenant, and expands the supported policy and address groups.
// The caller must authenticate and authorize the expected tenant and bind the
// snapshot digest/version to its authority; self-consistent bytes alone do not
// prove provenance or freshness. Input content must not be mutated concurrently.
// Diagnostics cover only explicitly documented provable cases; an empty list
// does not mean that there are no semantic conflicts. Other snapshot types,
// network paths, capabilities and installation safety are not validated here.
func AnalyzeIntentSnapshot(expectedTenant string, snapshot domain.Snapshot) (domain.IntentAnalysis, error) {
	return analyzeIntentSnapshot(expectedTenant, snapshot, nil)
}

func analyzeIntentSnapshot(expectedTenant string, snapshot domain.Snapshot, pins []domain.IPRuleSourceVersion) (domain.IntentAnalysis, error) {
	analysis, err := analyzePolicyDraftSnapshot(expectedTenant, snapshot, pins)
	if err != nil {
		return domain.IntentAnalysis{}, err
	}
	if err := ValidateDNSPolicyTarget(analysis, "", ""); err != nil {
		return domain.IntentAnalysis{}, err
	}
	return analysis, nil
}

// AnalyzePolicyDraftSnapshot accepts exact DNS group references for editing.
// A caller must not compile the ordinary Resolved policy into native rules
// until its target can also emit the predicates in DNSConditions.
func AnalyzePolicyDraftSnapshot(expectedTenant string, snapshot domain.Snapshot) (domain.IntentAnalysis, error) {
	return analyzePolicyDraftSnapshot(expectedTenant, snapshot, nil)
}

func analyzePolicyDraftSnapshot(expectedTenant string, snapshot domain.Snapshot, pins []domain.IPRuleSourceVersion) (domain.IntentAnalysis, error) {
	if strings.TrimSpace(expectedTenant) == "" {
		return domain.IntentAnalysis{}, fmt.Errorf("expected tenant ID is required")
	}
	if snapshot.Kind != domain.SnapshotIntent || strings.TrimSpace(snapshot.Version) == "" {
		return domain.IntentAnalysis{}, fmt.Errorf("intent snapshot kind and version are required")
	}
	if len(snapshot.Content) == 0 || len(snapshot.Content) > MaxIntentSnapshotBytes {
		return domain.IntentAnalysis{}, fmt.Errorf("intent snapshot size is invalid")
	}
	content := append([]byte(nil), snapshot.Content...)
	digest := sha256.Sum256(content)
	if snapshot.Digest != hex.EncodeToString(digest[:]) {
		return domain.IntentAnalysis{}, fmt.Errorf("intent snapshot digest must be matching lowercase SHA-256")
	}
	if !utf8.Valid(content) || !validJSONStringUnicode(content) {
		return domain.IntentAnalysis{}, fmt.Errorf("intent snapshot contains invalid Unicode")
	}
	if err := validateIntentJSON(content); err != nil {
		return domain.IntentAnalysis{}, fmt.Errorf("invalid intent snapshot: %w", err)
	}
	var doc intentDocument
	if err := json.Unmarshal(content, &doc); err != nil {
		return domain.IntentAnalysis{}, fmt.Errorf("invalid intent snapshot values: %w", err)
	}
	if doc.SchemaVersion != IntentSnapshotSchemaVersion {
		return domain.IntentAnalysis{}, fmt.Errorf("unsupported intent snapshot schema version")
	}
	if doc.TenantID != expectedTenant {
		return domain.IntentAnalysis{}, fmt.Errorf("intent snapshot tenant does not match expected scope")
	}
	policy, groups, err := doc.domainValues()
	if err != nil {
		return domain.IntentAnalysis{}, err
	}
	if err := checkIntentSourcePins(groups, pins); err != nil {
		return domain.IntentAnalysis{}, err
	}
	// The internal document is single-tenant and must not hide an invalid
	// unreferenced group, including a cycle or an empty object group.
	if len(groups) != 0 {
		refs := make([]domain.AddressGroupRef, 0, len(groups))
		for _, group := range groups {
			refs = append(refs, domain.AddressGroupRef{TenantID: group.TenantID, GroupID: group.ID})
		}
		if _, err := ExpandAddressGroups(doc.TenantID, groups, refs); err != nil {
			return domain.IntentAnalysis{}, fmt.Errorf("invalid address groups: %w", err)
		}
	}
	resolved, err := ResolveGroupedPolicy(policy, groups)
	if err != nil {
		return domain.IntentAnalysis{}, fmt.Errorf("invalid grouped policy: %w", err)
	}
	if doc.OpenWrtDNSWithdrawn && (len(doc.Rules) != 0 || len(doc.Groups) != 0 || len(doc.NativeImports) != 0 ||
		resolved.Policy.Default.Kind != domain.ActionBlock) {
		return domain.IntentAnalysis{}, fmt.Errorf("invalid OpenWrt DNS withdrawal")
	}
	var conditions []domain.DNSRuleCondition
	var groupsUsed []domain.PolicyServiceGroup
	for _, rule := range doc.Rules {
		if len(rule.Match.DestinationDomainGroups) != 0 {
			conditions = append(conditions, domain.DNSRuleCondition{RuleID: rule.ID, Groups: rule.Match.DestinationDomainGroups})
		}
		if rule.Match.ServiceGroup != nil {
			group, err := canonicalIntentServiceGroup(doc.TenantID, rule.Match)
			if err != nil {
				return domain.IntentAnalysis{}, err
			}
			groupsUsed = append(groupsUsed, group)
		}
	}
	var diagnostics []domain.IntentDiagnostic
	if len(conditions) == 0 {
		diagnostics, err = analyzeIntentDiagnostics(doc, resolved)
		if err != nil {
			return domain.IntentAnalysis{}, err
		}
	} else if _, err := dnsConditions(resolved.Policy.Rules, conditions, expectedTenant); err != nil {
		return domain.IntentAnalysis{}, err
	}
	return domain.IntentAnalysis{
		SchemaVersion:       doc.SchemaVersion,
		Input:               domain.SnapshotRef{Kind: snapshot.Kind, Version: snapshot.Version, Digest: snapshot.Digest},
		Resolved:            resolved,
		Diagnostics:         diagnostics,
		DNSConditions:       conditions,
		ServiceGroups:       groupsUsed,
		OpenWrtDNSWithdrawn: doc.OpenWrtDNSWithdrawn,
	}, nil
}

type intentDocument struct {
	SchemaVersion       string               `json:"schemaVersion"`
	TenantID            string               `json:"tenantId"`
	Default             intentAction         `json:"defaultAction"`
	Rules               []intentRule         `json:"rules"`
	Groups              []intentGroup        `json:"addressGroups"`
	NativeImports       []NativeImportRecord `json:"nativeImports,omitempty"`
	OpenWrtDNSWithdrawn bool                 `json:"openWrtDnsWithdrawn,omitempty"`
}

type intentAction struct {
	Kind         string                    `json:"kind"`
	Egress       *string                   `json:"egress,omitempty"`
	Alternatives *[]string                 `json:"alternatives,omitempty"`
	EgressGroup  *domain.PolicyEgressGroup `json:"egressGroup,omitempty"`
}

type intentRule struct {
	ID     string       `json:"id"`
	Order  int64        `json:"order"`
	Match  intentMatch  `json:"match"`
	Action intentAction `json:"action"`
}

type intentMatch struct {
	Sources                 []string                   `json:"sources,omitempty"`
	SourceGroups            []intentGroupRef           `json:"sourceGroups,omitempty"`
	NegateSources           bool                       `json:"negateSources,omitempty"`
	Destinations            []string                   `json:"destinations,omitempty"`
	DestinationGroups       []intentGroupRef           `json:"destinationGroups,omitempty"`
	DestinationDomainGroups []domain.DNSGroupVersion   `json:"destinationDomainGroups,omitempty"`
	NegateDestinations      bool                       `json:"negateDestinations,omitempty"`
	Protocols               []uint16                   `json:"protocols,omitempty"`
	NegateProtocols         bool                       `json:"negateProtocols,omitempty"`
	DestinationPorts        []intentPort               `json:"destinationPorts,omitempty"`
	NegateDestinationPorts  bool                       `json:"negateDestinationPorts,omitempty"`
	ServiceGroup            *domain.PolicyServiceGroup `json:"serviceGroup,omitempty"`
}

type intentPort struct {
	First uint16 `json:"first"`
	Last  uint16 `json:"last"`
}

type intentGroupRef struct {
	TenantID string `json:"tenantId"`
	GroupID  string `json:"groupId"`
}

type intentGroup struct {
	TenantID string                   `json:"tenantId"`
	ID       string                   `json:"id"`
	Library  *domain.PolicyLibraryPin `json:"library,omitempty"`
	Members  []intentGroupMember      `json:"members"`
}

type intentGroupMember struct {
	ID     string          `json:"id"`
	Prefix *string         `json:"prefix"`
	Group  *intentGroupRef `json:"group"`
}

func (doc intentDocument) domainValues() (domain.GroupedPolicy, []domain.AddressGroup, error) {
	if len(doc.NativeImports) > 128 {
		return domain.GroupedPolicy{}, nil, ErrNativeImport
	}
	for _, record := range doc.NativeImports {
		if !validNativeImportRecord(record) {
			return domain.GroupedPolicy{}, nil, ErrNativeImport
		}
	}
	defaultAction, err := doc.Default.domainValue()
	if err != nil {
		return domain.GroupedPolicy{}, nil, fmt.Errorf("default action: %w", err)
	}
	policy := domain.GroupedPolicy{TenantID: doc.TenantID, Default: &defaultAction}
	for _, rule := range doc.Rules {
		if err := rule.Match.validate(); err != nil {
			return domain.GroupedPolicy{}, nil, fmt.Errorf("rule %q match: %w", rule.ID, err)
		}
		action, err := rule.Action.domainValue()
		if err != nil {
			return domain.GroupedPolicy{}, nil, fmt.Errorf("rule %q action: %w", rule.ID, err)
		}
		sources, err := parseIntentPrefixes(rule.Match.Sources)
		if err != nil {
			return domain.GroupedPolicy{}, nil, fmt.Errorf("rule %q sources: %w", rule.ID, err)
		}
		destinations, err := parseIntentPrefixes(rule.Match.Destinations)
		if err != nil {
			return domain.GroupedPolicy{}, nil, fmt.Errorf("rule %q destinations: %w", rule.ID, err)
		}
		match := domain.Match{
			Sources: sources, NegateSources: rule.Match.NegateSources,
			Destinations: destinations, NegateDestinations: rule.Match.NegateDestinations,
			NegateProtocols:        rule.Match.NegateProtocols,
			NegateDestinationPorts: rule.Match.NegateDestinationPorts,
		}
		for _, protocol := range rule.Match.Protocols {
			if protocol > 255 {
				return domain.GroupedPolicy{}, nil, fmt.Errorf("rule %q has invalid protocol", rule.ID)
			}
			match.Protocols = append(match.Protocols, uint8(protocol))
		}
		for _, port := range rule.Match.DestinationPorts {
			match.DestinationPorts = append(match.DestinationPorts, domain.PortRange{First: port.First, Last: port.Last})
		}
		if rule.Match.ServiceGroup != nil {
			group, err := canonicalIntentServiceGroup(doc.TenantID, rule.Match)
			if err != nil {
				return domain.GroupedPolicy{}, nil, fmt.Errorf("rule %q service group: %w", rule.ID, err)
			}
			for _, protocol := range group.Definition.Protocols {
				match.Protocols = append(match.Protocols, uint8(protocol))
			}
			for _, port := range group.Definition.DestinationPorts {
				match.DestinationPorts = append(match.DestinationPorts, domain.PortRange{First: port.First, Last: port.Last})
			}
		}
		grouped := domain.GroupedPolicyRule{Rule: domain.Rule{ID: rule.ID, Order: rule.Order, Match: match, Action: action}}
		for _, ref := range rule.Match.SourceGroups {
			grouped.SourceGroups = append(grouped.SourceGroups, domain.AddressGroupRef{TenantID: ref.TenantID, GroupID: ref.GroupID})
		}
		for _, ref := range rule.Match.DestinationGroups {
			grouped.DestinationGroups = append(grouped.DestinationGroups, domain.AddressGroupRef{TenantID: ref.TenantID, GroupID: ref.GroupID})
		}
		policy.Rules = append(policy.Rules, grouped)
	}
	var groups []domain.AddressGroup
	for _, group := range doc.Groups {
		if group.TenantID != doc.TenantID {
			return domain.GroupedPolicy{}, nil, fmt.Errorf("address group is outside the intent tenant")
		}
		if pin := group.Library; pin != nil && (pin.TenantID != doc.TenantID || !pin.Reference().Valid()) {
			return domain.GroupedPolicy{}, nil, fmt.Errorf("group %q requires a scoped library version", group.ID)
		}
		out := domain.AddressGroup{TenantID: group.TenantID, ID: group.ID}
		for _, member := range group.Members {
			if (member.Prefix == nil) == (member.Group == nil) {
				return domain.GroupedPolicy{}, nil, fmt.Errorf("group %q member %q requires exactly one value", group.ID, member.ID)
			}
			item := domain.AddressGroupMember{ID: member.ID}
			if member.Prefix != nil {
				prefix, err := parseIntentPrefix(*member.Prefix)
				if err != nil {
					return domain.GroupedPolicy{}, nil, fmt.Errorf("group %q member %q: %w", group.ID, member.ID, err)
				}
				item.Prefix = prefix
			} else {
				item.Group = &domain.AddressGroupRef{TenantID: member.Group.TenantID, GroupID: member.Group.GroupID}
			}
			out.Members = append(out.Members, item)
		}
		groups = append(groups, out)
	}
	return policy, groups, nil
}

// An omitted condition is unrestricted. An explicitly empty set must not be
// converted to the same representation: doing so could widen the rule.
func (match intentMatch) validate() error {
	if (match.Sources != nil && len(match.Sources) == 0) ||
		(match.SourceGroups != nil && len(match.SourceGroups) == 0) ||
		(match.Destinations != nil && len(match.Destinations) == 0) ||
		(match.DestinationGroups != nil && len(match.DestinationGroups) == 0) ||
		(match.DestinationDomainGroups != nil && len(match.DestinationDomainGroups) == 0) ||
		(match.Protocols != nil && len(match.Protocols) == 0) ||
		(match.DestinationPorts != nil && len(match.DestinationPorts) == 0) {
		return fmt.Errorf("explicit match sets cannot be empty")
	}
	return nil
}

func (action intentAction) domainValue() (domain.Action, error) {
	switch domain.ActionKind(action.Kind) {
	case domain.ActionBlock:
		if action.Egress != nil || action.Alternatives != nil || action.EgressGroup != nil {
			return domain.Action{}, fmt.Errorf("block action cannot specify route fields")
		}
		return domain.Action{Kind: domain.ActionBlock}, nil
	case domain.ActionRoute:
		if action.Egress == nil || strings.TrimSpace(*action.Egress) == "" {
			return domain.Action{}, fmt.Errorf("route action requires an egress")
		}
		if group := action.EgressGroup; group != nil && (!group.Valid() || !domain.IsRegisteredEgressID(*action.Egress)) {
			return domain.Action{}, fmt.Errorf("invalid pinned egress group")
		}
		result := domain.Action{Kind: domain.ActionRoute, Egress: *action.Egress}
		if action.Alternatives != nil {
			for _, target := range *action.Alternatives {
				if strings.TrimSpace(target) == "" {
					return domain.Action{}, fmt.Errorf("alternative egress cannot be blank")
				}
			}
			result.Alternatives = append([]string(nil), (*action.Alternatives)...)
		}
		return result, nil
	default:
		return domain.Action{}, fmt.Errorf("unknown action kind")
	}
}

func parseIntentPrefixes(values []string) ([]netip.Prefix, error) {
	var result []netip.Prefix
	for _, value := range values {
		prefix, err := parseIntentPrefix(value)
		if err != nil {
			return nil, err
		}
		result = append(result, prefix)
	}
	return result, nil
}

func parseIntentPrefix(value string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(value)
	if err != nil {
		address, addressErr := netip.ParseAddr(value)
		if addressErr != nil || !validAddress(address) {
			return netip.Prefix{}, fmt.Errorf("invalid IP address or prefix")
		}
		prefix = netip.PrefixFrom(address, address.BitLen())
	}
	if !prefix.IsValid() || !validAddress(prefix.Addr()) {
		return netip.Prefix{}, fmt.Errorf("invalid IP address or prefix")
	}
	return prefix, nil
}

type intentJSONKind byte

const (
	intentObject intentJSONKind = iota
	intentArray
	intentString
	intentNumber
	intentBool
)

type intentJSONField struct {
	schema   *intentJSONSchema
	required bool
}

type intentJSONSchema struct {
	kind   intentJSONKind
	fields map[string]intentJSONField
	item   *intentJSONSchema
}

func intentObjectSchema(fields map[string]intentJSONField) *intentJSONSchema {
	return &intentJSONSchema{kind: intentObject, fields: fields}
}

func required(schema *intentJSONSchema) intentJSONField {
	return intentJSONField{schema: schema, required: true}
}
func optional(schema *intentJSONSchema) intentJSONField { return intentJSONField{schema: schema} }
func arrayOf(schema *intentJSONSchema) *intentJSONSchema {
	return &intentJSONSchema{kind: intentArray, item: schema}
}

func intentSchema() *intentJSONSchema {
	str := &intentJSONSchema{kind: intentString}
	number := &intentJSONSchema{kind: intentNumber}
	boolean := &intentJSONSchema{kind: intentBool}
	ref := intentObjectSchema(map[string]intentJSONField{"tenantId": required(str), "groupId": required(str)})
	dnsRef := intentObjectSchema(map[string]intentJSONField{"tenantId": required(str), "libraryId": required(str), "groupId": required(str),
		"revision": required(str), "sha256": required(str)})
	serviceRef := intentObjectSchema(map[string]intentJSONField{"tenantId": required(str), "libraryId": required(str),
		"revision": required(str), "sha256": required(str), "definition": required(serviceGroupSchema())})
	egressGroup := intentObjectSchema(map[string]intentJSONField{"tenantId": required(str), "libraryId": required(str),
		"revision": required(str), "sha256": required(str), "groupId": required(str)})
	action := intentObjectSchema(map[string]intentJSONField{"kind": required(str), "egress": optional(str), "alternatives": optional(arrayOf(str)), "egressGroup": optional(egressGroup)})
	port := intentObjectSchema(map[string]intentJSONField{"first": required(number), "last": required(number)})
	match := intentObjectSchema(map[string]intentJSONField{
		"sources": optional(arrayOf(str)), "sourceGroups": optional(arrayOf(ref)), "negateSources": optional(boolean),
		"destinations": optional(arrayOf(str)), "destinationGroups": optional(arrayOf(ref)), "negateDestinations": optional(boolean),
		"destinationDomainGroups": optional(arrayOf(dnsRef)),
		"protocols":               optional(arrayOf(number)), "negateProtocols": optional(boolean),
		"destinationPorts": optional(arrayOf(port)), "negateDestinationPorts": optional(boolean),
		"serviceGroup": optional(serviceRef),
	})
	rule := intentObjectSchema(map[string]intentJSONField{"id": required(str), "order": required(number), "match": required(match), "action": required(action)})
	member := intentObjectSchema(map[string]intentJSONField{"id": required(str), "prefix": optional(str), "group": optional(ref)})
	libraryPin := intentObjectSchema(map[string]intentJSONField{"tenantId": required(str), "libraryId": required(str),
		"revision": required(str), "sha256": required(str)})
	group := intentObjectSchema(map[string]intentJSONField{"tenantId": required(str), "id": required(str), "library": optional(libraryPin), "members": required(arrayOf(member))})
	importSubject := intentObjectSchema(map[string]intentJSONField{"source": required(str), "interfaceKey": required(str), "device": required(str)})
	nativeImport := intentObjectSchema(map[string]intentJSONField{"mode": required(str), "format": required(str), "nodeId": required(str), "namespaceId": required(str), "sourceSha256": required(str), "mappingSha256": required(str), "selections": required(arrayOf(str)), "ruleIds": required(arrayOf(str)), "subjects": required(arrayOf(importSubject))})
	return intentObjectSchema(map[string]intentJSONField{
		"schemaVersion": required(str), "tenantId": required(str), "defaultAction": required(action),
		"rules": required(arrayOf(rule)), "addressGroups": required(arrayOf(group)),
		"nativeImports":       optional(arrayOf(nativeImport)),
		"openWrtDnsWithdrawn": optional(boolean),
	})
}

func validateIntentJSON(content []byte) error {
	return validateSnapshotJSON(content, intentSchema())
}

func validateSnapshotJSON(content []byte, schema *intentJSONSchema) error {
	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.UseNumber()
	work := 0
	if err := validateIntentJSONValue(decoder, schema, 1, &work); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		if err != nil {
			return fmt.Errorf("invalid trailing content")
		}
		return fmt.Errorf("multiple JSON values")
	}
	return nil
}

func nextIntentToken(decoder *json.Decoder, work *int) (json.Token, error) {
	*work++
	if *work > MaxIntentJSONTokens {
		return nil, fmt.Errorf("intent JSON exceeds token limit")
	}
	token, err := decoder.Token()
	if err != nil {
		return nil, fmt.Errorf("invalid JSON")
	}
	if token == nil {
		return nil, fmt.Errorf("null is not supported")
	}
	return token, nil
}

func validateIntentJSONValue(decoder *json.Decoder, schema *intentJSONSchema, depth int, work *int) error {
	if depth > MaxIntentJSONDepth {
		return fmt.Errorf("intent JSON exceeds depth limit")
	}
	token, err := nextIntentToken(decoder, work)
	if err != nil {
		return err
	}
	switch schema.kind {
	case intentObject:
		if token != json.Delim('{') {
			return fmt.Errorf("expected object")
		}
		seen := make(map[string]bool)
		for decoder.More() {
			keyToken, err := nextIntentToken(decoder, work)
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return fmt.Errorf("expected object key")
			}
			field, exists := schema.fields[key]
			if !exists {
				return fmt.Errorf("unknown field %q", key)
			}
			if seen[key] {
				return fmt.Errorf("duplicate field %q", key)
			}
			seen[key] = true
			if err := validateIntentJSONValue(decoder, field.schema, depth+1, work); err != nil {
				return fmt.Errorf("field %q: %w", key, err)
			}
		}
		if end, err := nextIntentToken(decoder, work); err != nil || end != json.Delim('}') {
			return fmt.Errorf("invalid object end")
		}
		var missing []string
		for key, field := range schema.fields {
			if field.required && !seen[key] {
				missing = append(missing, key)
			}
		}
		if len(missing) != 0 {
			sort.Strings(missing)
			return fmt.Errorf("required field %q is missing", missing[0])
		}
	case intentArray:
		if token != json.Delim('[') {
			return fmt.Errorf("expected array")
		}
		for decoder.More() {
			if err := validateIntentJSONValue(decoder, schema.item, depth+1, work); err != nil {
				return err
			}
		}
		if end, err := nextIntentToken(decoder, work); err != nil || end != json.Delim(']') {
			return fmt.Errorf("invalid array end")
		}
	case intentString:
		if _, ok := token.(string); !ok {
			return fmt.Errorf("expected string")
		}
	case intentNumber:
		if _, ok := token.(json.Number); !ok {
			return fmt.Errorf("expected number")
		}
	case intentBool:
		if _, ok := token.(bool); !ok {
			return fmt.Errorf("expected boolean")
		}
	default:
		return fmt.Errorf("invalid internal JSON schema")
	}
	return nil
}

// encoding/json replaces unpaired UTF-16 surrogate escapes. Reject them so
// distinct byte strings cannot silently turn into the same identifier.
func validJSONStringUnicode(content []byte) bool {
	inString := false
	for i := 0; i < len(content); i++ {
		if !inString {
			if content[i] == '"' {
				inString = true
			}
			continue
		}
		if content[i] == '"' {
			inString = false
			continue
		}
		if content[i] != '\\' {
			continue
		}
		i++
		if i >= len(content) {
			return false
		}
		if content[i] != 'u' {
			continue
		}
		if i+4 >= len(content) {
			return false
		}
		value, err := strconv.ParseUint(string(content[i+1:i+5]), 16, 16)
		if err != nil {
			return false
		}
		i += 4
		if value >= 0xDC00 && value <= 0xDFFF {
			return false
		}
		if value >= 0xD800 && value <= 0xDBFF {
			if i+6 >= len(content) || content[i+1] != '\\' || content[i+2] != 'u' {
				return false
			}
			low, err := strconv.ParseUint(string(content[i+3:i+7]), 16, 16)
			if err != nil || low < 0xDC00 || low > 0xDFFF {
				return false
			}
			i += 6
		}
	}
	return !inString
}
