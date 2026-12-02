package compiler

import (
	"cmp"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"switchyard/internal/domain"
)

const MaxNativeImportTransferBytes = 256 << 10

// NativeImportTask contains only the authorized mappings and selection
// identities needed on the node. Neither browser candidate nor document path
// is part of this protocol.
type NativeImportTask struct {
	ID          string                     `json:"id"`
	Catalog     NativeImportCatalogRequest `json:"catalog"`
	Fingerprint string                     `json:"catalogSha256,omitempty"`
	Selections  []string                   `json:"selectionIds,omitempty"`
	SourceOnly  bool                       `json:"sourceOnly,omitempty"`
}

// NativeImportTransfer contains a verified conversion of the selected rules.
// It excludes the original native document and the controller's saved draft.
type NativeImportTransfer struct {
	Provenance NativeImportRecord   `json:"provenance"`
	Rules      []NativeImportedRule `json:"rules"`
}

type NativeImportResult struct {
	ID       string                `json:"id"`
	State    string                `json:"state"`
	Catalog  *NativeImportCatalog  `json:"catalog,omitempty"`
	Transfer *NativeImportTransfer `json:"transfer,omitempty"`
}

func NativeImportSourceID(format string) bool { return nativeImportFormat(format) }

func (task NativeImportTask) Valid() bool {
	if !validPathDigest(task.ID) || !validNativeCatalogRequest(task.Catalog) {
		return false
	}
	if task.SourceOnly && task.Fingerprint == "" {
		return len(task.Selections) == 0 && len(task.Catalog.Subjects) == 0 && len(task.Catalog.Egresses) == 0
	}
	if len(task.Catalog.Subjects) == 0 || len(task.Catalog.Egresses) == 0 {
		return false
	}
	if task.Fingerprint == "" {
		return len(task.Selections) == 0
	}
	if !validPathDigest(task.Fingerprint) || len(task.Selections) == 0 || len(task.Selections) > 128 {
		return false
	}
	seen := make(map[string]bool, len(task.Selections))
	for _, id := range task.Selections {
		if !validPathDigest(id) || seen[id] {
			return false
		}
		seen[id] = true
	}
	return true
}

// ExecuteNativeImportTask is executed on the native host. The caller keeps
// the source bytes local and transfers only its structured result.
func ExecuteNativeImportTask(task NativeImportTask, source []byte) NativeImportResult {
	out := NativeImportResult{ID: task.ID, State: "unsupported"}
	if !task.Valid() {
		return out
	}
	if task.SourceOnly {
		return executeNativeImportFromSource(task, source)
	}
	catalog, err := InspectNativePolicyImport(task.Catalog, source)
	if err != nil {
		return out
	}
	if task.Fingerprint == "" {
		out.State, out.Catalog = "ready", &catalog
		return out
	}
	if catalog.Fingerprint != task.Fingerprint {
		out.State = "stale"
		return out
	}
	proposal, err := PrepareCatalogNativePolicyImport(NativeImportCatalogSelection{
		Catalog: task.Catalog, Fingerprint: task.Fingerprint, Selections: task.Selections,
	}, source, emptyNativeImportBase(task.Catalog.TenantID))
	if err == nil {
		out.State = "ready"
		out.Transfer = &NativeImportTransfer{Provenance: proposal.Provenance, Rules: proposal.Rules}
	}
	return out
}

func emptyNativeImportBase(tenant string) []byte {
	base, _ := json.Marshal(intentDocument{SchemaVersion: IntentSnapshotSchemaVersion, TenantID: tenant,
		Default: intentAction{Kind: string(domain.ActionBlock)}, Rules: []intentRule{}, Groups: []intentGroup{}})
	return base
}

func executeNativeImportFromSource(task NativeImportTask, source []byte) NativeImportResult {
	out := NativeImportResult{ID: task.ID, State: "unsupported"}
	catalog, selectors, err := inspectNativeImportSource(task.Catalog, source)
	if err != nil {
		return out
	}
	if task.Fingerprint == "" {
		out.State, out.Catalog = "ready", &catalog
		return out
	}
	if task.Fingerprint != catalog.Fingerprint {
		out.State = "stale"
		return out
	}
	request := nativeTransferCatalogRequest(task.Catalog, catalog.SourceDigest)
	for _, id := range task.Selections {
		selector, exists := selectors[id]
		if !exists {
			return out
		}
		request.Selections = append(request.Selections, selector)
	}
	proposal, err := PrepareNativePolicyImport(request, source, emptyNativeImportBase(request.TenantID))
	if err != nil {
		out.State = "mapping-unavailable"
		return out
	}
	proposal.Provenance.Selections = slices.Clone(task.Selections)
	out.State, out.Transfer = "ready", &NativeImportTransfer{Provenance: proposal.Provenance, Rules: proposal.Rules}
	return out
}

// ValidateNativeImportResult limits a node response to the exact request,
// including every source host, egress and attested mapping.
func ValidateNativeImportResult(task NativeImportTask, result NativeImportResult) bool {
	if !task.Valid() || result.ID != task.ID {
		return false
	}
	switch result.State {
	case "unavailable", "unsupported", "stale", "mapping-unavailable":
		return result.Catalog == nil && result.Transfer == nil
	case "ready":
		if task.Fingerprint == "" {
			if task.SourceOnly {
				return result.Transfer == nil && validTransferredSourceCatalog(task, result.Catalog)
			}
			return result.Transfer == nil && validTransferredCatalog(task, result.Catalog)
		}
		return result.Catalog == nil && validNativeImportTransfer(task, result.Transfer)
	default:
		return false
	}
}

func validTransferredCatalog(task NativeImportTask, catalog *NativeImportCatalog) bool {
	if catalog == nil || catalog.SchemaVersion != NativeImportCatalogSchema || catalog.Format != task.Catalog.Format ||
		!validPathDigest(catalog.SourceDigest) || !validPathDigest(catalog.Fingerprint) || catalog.Rows == nil ||
		len(catalog.Rows) > maxNativeCatalogSelectors || catalog.UnavailableCount < 0 || catalog.UnavailableCount > maxNativeCatalogSelectors-len(catalog.Rows) {
		return false
	}
	request := nativeTransferCatalogRequest(task.Catalog, catalog.SourceDigest)
	encoded, _ := json.Marshal(request)
	if catalog.Fingerprint != policyDigest(append([]byte(NativeImportCatalogSchema+"\x00"), encoded...)) {
		return false
	}
	seen := map[string]bool{}
	previous, facts := 0, 0
	for _, row := range catalog.Rows {
		if !validPathDigest(row.SelectionID) || seen[row.SelectionID] || row.Position <= previous ||
			row.Position > len(catalog.Rows)+catalog.UnavailableCount || len(row.Rules) == 0 {
			return false
		}
		previous, seen[row.SelectionID] = row.Position, true
		for _, rule := range row.Rules {
			facts += 1 + len(rule.Sources) + len(rule.Destinations) + len(rule.Protocols) + len(rule.DestinationPorts)
			if facts > maxNativeCatalogFacts || !validTransferredRule(task, rule.Sources, rule.Destinations, rule.Protocols, rule.DestinationPorts, rule.EgressID) {
				return false
			}
		}
	}
	return true
}

func validNativeImportTransfer(task NativeImportTask, transfer *NativeImportTransfer) bool {
	if transfer == nil || !validNativeImportRecord(transfer.Provenance) || len(transfer.Rules) != len(transfer.Provenance.RuleIDs) ||
		transfer.Provenance.NodeID != task.Catalog.NodeID || transfer.Provenance.NamespaceID != task.Catalog.NamespaceID ||
		transfer.Provenance.Format != task.Catalog.Format || !slices.Equal(transfer.Provenance.Selections, task.Selections) {
		return false
	}
	native := nativeTransferCatalogRequest(task.Catalog, transfer.Provenance.SourceDigest)
	declared, _ := json.Marshal(native)
	fingerprint := policyDigest(append([]byte(NativeImportCatalogSchema+"\x00"), declared...))
	if task.SourceOnly {
		fingerprint = nativeSourceFingerprint(task.Catalog, transfer.Provenance.SourceDigest)
	}
	if task.Fingerprint != fingerprint {
		return false
	}
	mapping, _ := json.Marshal(native.Egresses)
	if transfer.Provenance.MappingDigest != policyDigest(mapping) || !slices.Equal(transfer.Provenance.Subjects, native.Subjects) {
		return false
	}
	facts := 0
	for i, rule := range transfer.Rules {
		match := rule.Match
		facts += 1 + len(match.Sources) + len(match.Destinations) + len(match.Protocols) + len(match.Ports)
		ports := make([]domain.PortRange, 0, len(match.Ports))
		for _, port := range match.Ports {
			ports = append(ports, domain.PortRange{First: port.First, Last: port.Last})
		}
		if facts > maxNativeCatalogFacts || rule.Action.Kind != domain.ActionRoute || !validTransferredRuleID(rule.ID) ||
			rule.ID != transfer.Provenance.RuleIDs[i] || rule.Order != int64(i+1)*10 ||
			!validTransferredRule(task, match.Sources, match.Destinations, match.Protocols, ports, rule.Action.Egress) {
			return false
		}
	}
	return true
}

func validTransferredRuleID(id string) bool {
	short, found := strings.CutPrefix(id, "import-")
	decoded, err := hex.DecodeString(short)
	return found && err == nil && len(decoded) == 16 && short == hex.EncodeToString(decoded)
}

func nativeTransferCatalogRequest(catalog NativeImportCatalogRequest, digest string) NativeImportRequest {
	r := NativeImportRequest{TenantID: catalog.TenantID, NodeID: catalog.NodeID, NamespaceID: catalog.NamespaceID, Format: catalog.Format,
		SourceDigest: digest, Subjects: slices.Clone(catalog.Subjects), Egresses: slices.Clone(catalog.Egresses)}
	slices.SortFunc(r.Subjects, func(a, b NativeImportSubject) int {
		return cmp.Or(a.Source.Compare(b.Source), cmp.Compare(a.InterfaceKey, b.InterfaceKey), cmp.Compare(a.Device, b.Device))
	})
	slices.SortFunc(r.Egresses, func(a, b NativeImportEgress) int { return cmp.Compare(a.ID, b.ID) })
	return r
}

func validTransferredRule(task NativeImportTask, sources, destinations []netip.Prefix, protocols []uint16, ports []domain.PortRange, egress string) bool {
	if len(sources) == 0 || !slices.ContainsFunc(task.Catalog.Egresses, func(e NativeImportEgress) bool { return e.ID == egress }) {
		return false
	}
	for _, source := range sources {
		if !slices.ContainsFunc(task.Catalog.Subjects, func(s NativeImportSubject) bool { return s.Source == source }) {
			return false
		}
	}
	for _, destination := range destinations {
		if !destination.IsValid() || destination != destination.Masked() || !validAddress(destination.Addr()) {
			return false
		}
	}
	for _, number := range protocols {
		if number > 255 {
			return false
		}
	}
	for _, port := range ports {
		if port.First > port.Last {
			return false
		}
	}
	return true
}

// MergeNativePolicyImportTransfer adds a node's scoped conversion to the
// exact controller-side draft. It preserves the other policy fields and
// keeps the native agent from receiving unrelated rules or object groups.
func MergeNativePolicyImportTransfer(task NativeImportTask, transfer *NativeImportTransfer, replaceRuleIDs []string, base []byte) (NativeImportProposal, error) {
	if !task.Valid() || task.Fingerprint == "" || !validNativeImportTransfer(task, transfer) || len(replaceRuleIDs) > 128 {
		return NativeImportProposal{}, ErrNativeImport
	}
	return mergeNativePolicyImport(task.Catalog.TenantID, transfer.Provenance, slices.Clone(transfer.Rules), replaceRuleIDs, base)
}

func mergeNativePolicyImport(tenant string, record NativeImportRecord, rules []NativeImportedRule, replaceRuleIDs []string, base []byte) (NativeImportProposal, error) {
	var empty NativeImportProposal
	if _, err := AnalyzeIntentSnapshot(tenant, domain.Snapshot{Kind: domain.SnapshotIntent, Version: "native-import-base", Digest: policyDigest(base), Content: base}); err != nil {
		return empty, err
	}
	var document map[string]json.RawMessage
	var old []json.RawMessage
	if json.Unmarshal(base, &document) != nil || json.Unmarshal(document["rules"], &old) != nil {
		return empty, ErrNativeImport
	}
	replace := map[string]bool{}
	for _, id := range replaceRuleIDs {
		if replace[id] {
			return empty, ErrNativeImport
		}
		replace[id] = true
	}
	retained := []json.RawMessage{}
	// Rule-array order is not the execution order. Replace at the first selected
	// rule's actual priority, so an existing catch-all cannot shadow the import.
	orderOf := func(raw json.RawMessage) int64 {
		var r struct {
			Order int64 `json:"order"`
		}
		_ = json.Unmarshal(raw, &r)
		return r.Order
	}
	slices.SortStableFunc(old, func(a, b json.RawMessage) int {
		p, q := orderOf(a), orderOf(b)
		if p < q {
			return -1
		}
		if p > q {
			return 1
		}
		return 0
	})
	insertAt := -1
	for _, raw := range old {
		var rule struct {
			ID    string `json:"id"`
			Order int64  `json:"order"`
		}
		if json.Unmarshal(raw, &rule) != nil {
			return empty, ErrNativeImport
		}
		if replace[rule.ID] {
			if insertAt < 0 {
				insertAt = len(retained)
			}
			delete(replace, rule.ID)
			continue
		}
		retained = append(retained, raw)
	}
	if len(replace) != 0 {
		return empty, fmt.Errorf("%w: replacement rules are missing", ErrNativeImport)
	}
	if insertAt < 0 {
		insertAt = len(retained)
	}
	for i := range rules {
		rules[i].Order = int64(insertAt+i+1) * 10
		for _, raw := range retained {
			var row struct {
				ID string `json:"id"`
			}
			_ = json.Unmarshal(raw, &row)
			if row.ID == rules[i].ID {
				return empty, fmt.Errorf("%w: import rule already exists; select it explicitly for replacement", ErrNativeImport)
			}
		}
	}
	merged := make([]json.RawMessage, 0, len(retained)+len(rules))
	merged = append(merged, retained[:insertAt]...)
	for _, r := range rules {
		raw, _ := json.Marshal(r)
		merged = append(merged, raw)
	}
	merged = append(merged, retained[insertAt:]...)
	for i, raw := range merged {
		order := int64(i+1) * 10
		if orderOf(raw) == order {
			continue
		}
		var row map[string]json.RawMessage
		if json.Unmarshal(raw, &row) != nil {
			return empty, ErrNativeImport
		}
		row["order"], _ = json.Marshal(order)
		merged[i], _ = json.Marshal(row)
	}
	if !validNativeImportRecord(record) {
		return empty, ErrNativeImport
	}
	var history []NativeImportRecord
	if raw, ok := document["nativeImports"]; ok && json.Unmarshal(raw, &history) != nil {
		return empty, ErrNativeImport
	}
	history = append(history, record)
	if len(history) > 128 {
		return empty, ErrNativeImport
	}
	document["rules"], _ = json.Marshal(merged)
	document["nativeImports"], _ = json.Marshal(history)
	candidate, _ := json.Marshal(document)
	if _, err := AnalyzeIntentSnapshot(tenant, domain.Snapshot{Kind: domain.SnapshotIntent, Version: "native-import-candidate", Digest: policyDigest(candidate), Content: candidate}); err != nil {
		return empty, err
	}
	return NativeImportProposal{SchemaVersion: NativeImportSchema, Provenance: record, Candidate: candidate, CandidateHash: policyDigest(candidate), Rules: rules}, nil
}
