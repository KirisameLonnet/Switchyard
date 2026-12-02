package compiler

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"unicode/utf8"

	"switchyard/internal/domain"
)

const (
	NativeImportCatalogSchema = "switchyard.native-policy-catalog.v1"
	maxNativeCatalogSelectors = 512
	maxNativeCatalogFacts     = 16384
)

// NativeImportCatalogRequest uses mappings obtained from the authorized
// inventory, never native names supplied by an untrusted browser. A row is
// selectable only when it can be copied with these exact mappings.
type NativeImportCatalogRequest struct {
	TenantID    string                `json:"tenantId"`
	NodeID      string                `json:"nodeId"`
	NamespaceID string                `json:"namespaceId"`
	Format      string                `json:"format"`
	Subjects    []NativeImportSubject `json:"subjects"`
	Egresses    []NativeImportEgress  `json:"egresses"`
}

type NativeImportCatalogRule struct {
	Sources           []netip.Prefix     `json:"sources"`
	Destinations      []netip.Prefix     `json:"destinations,omitempty"`
	Protocols         []uint16           `json:"protocols,omitempty"`
	DestinationPorts  []domain.PortRange `json:"destinationPorts,omitempty"`
	EgressID          string             `json:"egressId"`
	OutletFingerprint string             `json:"outletFingerprint,omitempty"`
}

type NativeImportCatalogRow struct {
	SelectionID string                    `json:"selectionId"`
	Position    int                       `json:"position"`
	Rules       []NativeImportCatalogRule `json:"rules"`
	SummaryKind string                    `json:"summaryKind,omitempty"`
	Copyable    bool                      `json:"copyable,omitempty"`
}

type NativeImportCatalog struct {
	SchemaVersion    string                   `json:"schemaVersion"`
	Format           string                   `json:"format"`
	SourceDigest     string                   `json:"sourceSha256"`
	Fingerprint      string                   `json:"catalogSha256"`
	Rows             []NativeImportCatalogRow `json:"rows"`
	UnavailableCount int                      `json:"unavailableCount"`
}

type NativeImportCatalogSelection struct {
	Catalog        NativeImportCatalogRequest `json:"catalog"`
	Fingerprint    string                     `json:"catalogSha256"`
	Selections     []string                   `json:"selections"`
	ReplaceRuleIDs []string                   `json:"replaceRuleIds,omitempty"`
}

// InspectNativePolicyImport emits only supported structured summaries. Raw
// native selection names, comments and unrelated configuration are private
// to the caller that read the node source.
func InspectNativePolicyImport(request NativeImportCatalogRequest, source []byte) (NativeImportCatalog, error) {
	catalog, _, _, err := inspectNativePolicyImport(request, source)
	return catalog, err
}

// PrepareCatalogNativePolicyImport repeats catalog validation against current
// source bytes and mappings before preparing a copy-only draft. Fingerprint
// comparison prevents a prior selection from applying to changed bytes or
// changed mappings. It never writes the source or publishes the intent.
func PrepareCatalogNativePolicyImport(selection NativeImportCatalogSelection, source, base []byte) (NativeImportProposal, error) {
	var empty NativeImportProposal
	if !validPathDigest(selection.Fingerprint) || len(selection.Selections) == 0 || len(selection.Selections) > 128 {
		return empty, ErrNativeImport
	}
	catalog, selectors, request, err := inspectNativePolicyImport(selection.Catalog, source)
	if err != nil || catalog.Fingerprint != selection.Fingerprint {
		return empty, fmt.Errorf("%w: source or mapping changed", ErrNativeImport)
	}
	seen := make(map[string]bool, len(selection.Selections))
	for _, id := range selection.Selections {
		selector, found := selectors[id]
		if !found || seen[id] {
			return empty, ErrNativeImport
		}
		seen[id] = true
		request.Selections = append(request.Selections, selector)
	}
	request.ReplaceRuleIDs = selection.ReplaceRuleIDs
	proposal, err := PrepareNativePolicyImport(request, source, base)
	if err != nil {
		return empty, err
	}
	// Preserve the ordinary native-import provenance, replacing raw names
	// with the exact safe selectors that the client confirmed.
	proposal.Provenance.Selections = slices.Clone(selection.Selections)
	var document map[string]json.RawMessage
	var records []NativeImportRecord
	if json.Unmarshal(proposal.Candidate, &document) != nil || json.Unmarshal(document["nativeImports"], &records) != nil || len(records) == 0 {
		return empty, ErrNativeImport
	}
	records[len(records)-1] = proposal.Provenance
	document["nativeImports"], err = json.Marshal(records)
	if err != nil {
		return empty, ErrNativeImport
	}
	proposal.Candidate, err = json.Marshal(document)
	if err != nil {
		return empty, ErrNativeImport
	}
	proposal.CandidateHash = policyDigest(proposal.Candidate)
	return proposal, nil
}

func inspectNativePolicyImport(request NativeImportCatalogRequest, source []byte) (NativeImportCatalog, map[string]string, NativeImportRequest, error) {
	var empty NativeImportCatalog
	if len(source) == 0 || len(source) > MaxNativeImportBytes || !utf8.Valid(source) || !validNativeCatalogRequest(request) {
		return empty, nil, NativeImportRequest{}, ErrNativeImport
	}
	native := NativeImportRequest{
		TenantID: request.TenantID, NodeID: request.NodeID, NamespaceID: request.NamespaceID, Format: request.Format,
		SourceDigest: policyDigest(source), Subjects: slices.Clone(request.Subjects), Egresses: slices.Clone(request.Egresses),
	}
	slices.SortFunc(native.Subjects, func(a, b NativeImportSubject) int {
		return cmp.Or(a.Source.Compare(b.Source), cmp.Compare(a.InterfaceKey, b.InterfaceKey), cmp.Compare(a.Device, b.Device))
	})
	slices.SortFunc(native.Egresses, func(a, b NativeImportEgress) int { return cmp.Compare(a.ID, b.ID) })
	encoded, err := json.Marshal(native)
	if err != nil {
		return empty, nil, NativeImportRequest{}, ErrNativeImport
	}
	fingerprint := policyDigest(append([]byte(NativeImportCatalogSchema+"\x00"), encoded...))
	entries, importOne, err := nativeCatalogSelectors(request.Format, source)
	if err != nil || len(entries) > maxNativeCatalogSelectors {
		return empty, nil, NativeImportRequest{}, ErrNativeImport
	}
	catalog := NativeImportCatalog{SchemaVersion: NativeImportCatalogSchema, Format: request.Format, SourceDigest: native.SourceDigest,
		Fingerprint: fingerprint, Rows: []NativeImportCatalogRow{}}
	selectors := make(map[string]string, len(entries))
	total := 0
	for i, entry := range entries {
		if !validPlanID(entry) {
			catalog.UnavailableCount++
			continue
		}
		candidate := native
		candidate.Selections = []string{entry}
		rules, err := importOne(candidate)
		if err != nil || len(rules) == 0 || len(rules) > 1024 {
			catalog.UnavailableCount++
			continue
		}
		id := policyDigest([]byte(NativeImportCatalogSchema + "\x00" + fingerprint + "\x00" + entry))
		if _, duplicate := selectors[id]; duplicate {
			return empty, nil, NativeImportRequest{}, ErrNativeImport
		}
		row := NativeImportCatalogRow{SelectionID: id, Position: i + 1}
		for _, rule := range rules {
			match := rule.Match
			total += 1 + len(match.Sources) + len(match.Destinations) + len(match.Protocols) + len(match.Ports)
			if total > maxNativeCatalogFacts {
				return empty, nil, NativeImportRequest{}, fmt.Errorf("%w: catalog exceeds summary limit", ErrNativeImport)
			}
			projected := NativeImportCatalogRule{Sources: match.Sources, Destinations: match.Destinations, Protocols: match.Protocols, EgressID: rule.Action.Egress}
			for _, port := range match.Ports {
				projected.DestinationPorts = append(projected.DestinationPorts, domain.PortRange{First: port.First, Last: port.Last})
			}
			row.Rules = append(row.Rules, projected)
		}
		catalog.Rows = append(catalog.Rows, row)
		selectors[id] = entry
	}
	return catalog, selectors, native, nil
}

func validNativeCatalogRequest(request NativeImportCatalogRequest) bool {
	if !validPlanID(request.TenantID) || !validPlanID(request.NodeID) || !validPlanID(request.NamespaceID) || !nativeImportFormat(request.Format) ||
		len(request.Subjects) > 1024 || len(request.Egresses) > 128 {
		return false
	}
	subjects := make(map[NativeImportSubject]bool, len(request.Subjects))
	for _, subject := range request.Subjects {
		if !routeHost(subject.Source) || !validPlanID(subject.InterfaceKey) || !validLinuxInterface(subject.Device) || subjects[subject] {
			return false
		}
		subjects[subject] = true
	}
	egresses := make(map[string]bool, len(request.Egresses))
	for _, egress := range request.Egresses {
		if !validPlanID(egress.ID) || !validPlanID(egress.InterfaceKey) || !validLinuxInterface(egress.Device) || egresses[egress.ID] ||
			(egress.GatewayName != "" && !validPlanID(egress.GatewayName)) || (egress.NextHop.IsValid() && !validAddress(egress.NextHop)) {
			return false
		}
		egresses[egress.ID] = true
	}
	return true
}

func nativeCatalogSelectors(format string, raw []byte) ([]string, func(NativeImportRequest) ([]NativeImportedRule, error), error) {
	switch format {
	case "uci-network.v1":
		sections, err := nativeUCISections(raw)
		if err != nil {
			return nil, nil, ErrNativeImport
		}
		return nativeUCICatalogSelectors(sections)
	case "opnsense-filter.v1":
		rules, err := nativePFRules(raw)
		if err != nil || len(rules) > maxNativeCatalogSelectors {
			return nil, nil, ErrNativeImport
		}
		selectors := make([]string, len(rules))
		for i := range rules {
			selectors[i] = "filter/rule/" + strconv.Itoa(i)
		}
		return selectors, func(request NativeImportRequest) ([]NativeImportedRule, error) {
			return importPFPolicyRules(request, rules)
		}, nil
	case "bird-static.v1":
		tokens, err := nativeBIRDTokens(raw)
		if err != nil {
			return nil, nil, ErrNativeImport
		}
		return nativeBIRDCatalogSelectors(tokens)
	}
	return nil, nil, ErrNativeImport
}

func nativeUCICatalogSelectors(sections []nativeUCISection) ([]string, func(NativeImportRequest) ([]NativeImportedRule, error), error) {
	counts := make(map[string]int)
	rows := make(map[string]nativeUCISection)
	tables := make(map[string][]nativeUCISection)
	var selectors []string
	for _, section := range sections {
		counts[section.name]++
		switch section.kind {
		case "rule", "rule6":
			selectors = append(selectors, section.name)
			rows[section.name] = section
		case "route", "route6":
			table := section.fields["table"]
			tables[table] = append(tables[table], section)
		}
	}
	return selectors, func(request NativeImportRequest) ([]NativeImportedRule, error) {
		name := request.Selections[0]
		row := rows[name]
		table := tables[row.fields["lookup"]]
		if counts[name] != 1 || len(table) > 1024 {
			return nil, ErrNativeImport
		}
		return importUCIPolicySections(request, append(slices.Clone(table), row))
	}, nil
}

func nativeBIRDCatalogSelectors(tokens []nativeBIRDToken) ([]string, func(NativeImportRequest) ([]NativeImportedRule, error), error) {
	var selectors []string
	counts := make(map[string]int)
	for i := 0; i+3 < len(tokens); i++ {
		if !tokens[i].quoted && tokens[i].value == "protocol" && tokens[i+1].value == "static" {
			name := tokens[i+2].value
			selectors = append(selectors, name)
			counts[name]++
		}
	}
	return selectors, func(request NativeImportRequest) ([]NativeImportedRule, error) {
		if counts[request.Selections[0]] != 1 {
			return nil, ErrNativeImport
		}
		return importBIRDPolicyTokens(request, tokens)
	}, nil
}
