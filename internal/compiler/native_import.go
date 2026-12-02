package compiler

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"

	"switchyard/internal/domain"
)

const NativeImportSchema = "switchyard.native-policy-import.v1"
const MaxNativeImportBytes = 2 << 20

var ErrNativeImport = errors.New("native policy import cannot preserve the selected rule semantics")

// Import is an explicit copy into product intent. It grants no ownership of
// source files, native rules, route tables, gateways or routing protocols.
type NativeImportSubject struct {
	Source       netip.Prefix `json:"source"`
	InterfaceKey string       `json:"interfaceKey"`
	Device       string       `json:"device"`
}
type NativeImportEgress struct {
	ID           string     `json:"id"`
	InterfaceKey string     `json:"interfaceKey"`
	Device       string     `json:"device"`
	GatewayName  string     `json:"gatewayName,omitempty"`
	NextHop      netip.Addr `json:"nextHop,omitempty"`
}
type NativeImportRecord struct {
	Mode          string                `json:"mode"`
	Format        string                `json:"format"`
	NodeID        string                `json:"nodeId"`
	NamespaceID   string                `json:"namespaceId"`
	SourceDigest  string                `json:"sourceSha256"`
	MappingDigest string                `json:"mappingSha256"`
	Selections    []string              `json:"selections"`
	RuleIDs       []string              `json:"ruleIds"`
	Subjects      []NativeImportSubject `json:"subjects"`
}
type NativeImportRequest struct {
	TenantID       string                `json:"tenantId"`
	NodeID         string                `json:"nodeId"`
	NamespaceID    string                `json:"namespaceId"`
	Format         string                `json:"format"`
	SourceDigest   string                `json:"sourceSha256"`
	Selections     []string              `json:"selections"`
	Subjects       []NativeImportSubject `json:"subjects"`
	Egresses       []NativeImportEgress  `json:"egresses"`
	ReplaceRuleIDs []string              `json:"replaceRuleIds"`
}
type nativeImportedMatch struct {
	Sources      []netip.Prefix `json:"sources"`
	Destinations []netip.Prefix `json:"destinations,omitempty"`
	Protocols    []uint16       `json:"protocols,omitempty"`
	Ports        []intentPort   `json:"destinationPorts,omitempty"`
}
type nativeImportedAction struct {
	Kind   domain.ActionKind `json:"kind"`
	Egress string            `json:"egress,omitempty"`
}
type NativeImportedRule struct {
	ID       string               `json:"id"`
	Order    int64                `json:"order"`
	Match    nativeImportedMatch  `json:"match"`
	Action   nativeImportedAction `json:"action"`
	selector string
	priority int64
}
type NativeImportProposal struct {
	SchemaVersion string               `json:"schemaVersion"`
	Installable   bool                 `json:"installable"`
	Provenance    NativeImportRecord   `json:"provenance"`
	Candidate     json.RawMessage      `json:"candidate"`
	CandidateHash string               `json:"candidateSha256"`
	Rules         []NativeImportedRule `json:"rules"`
}

func validNativeImportRecord(r NativeImportRecord) bool {
	if r.Mode != "copy" || !nativeImportFormat(r.Format) || !validPlanID(r.NodeID) || !validPlanID(r.NamespaceID) || !validPathDigest(r.SourceDigest) || !validPathDigest(r.MappingDigest) || len(r.Selections) == 0 || len(r.Selections) > 128 || len(r.RuleIDs) == 0 || len(r.RuleIDs) > 1024 || len(r.Subjects) == 0 || len(r.Subjects) > 1024 {
		return false
	}
	seen := map[string]bool{}
	for _, id := range r.RuleIDs {
		if !validPlanID(id) || seen[id] {
			return false
		}
		seen[id] = true
	}
	for _, s := range r.Subjects {
		if !routeHost(s.Source) || !validPlanID(s.InterfaceKey) || !validLinuxInterface(s.Device) {
			return false
		}
	}
	for _, id := range r.Selections {
		if id == "" || len(id) > 256 || strings.ContainsAny(id, "\r\n\x00") {
			return false
		}
	}
	return true
}
func nativeImportFormat(f string) bool {
	return f == "uci-network.v1" || f == "opnsense-filter.v1" || f == "bird-static.v1"
}

// PrepareNativePolicyImport is pure and does not attest appliance freshness.
// Publication still needs the registered inventory/capabilities and node checks.
// Every selected source construct is either fully translated or rejected.
func PrepareNativePolicyImport(req NativeImportRequest, source, base []byte) (NativeImportProposal, error) {
	var empty NativeImportProposal
	if len(source) == 0 || len(source) > MaxNativeImportBytes || !validPlanID(req.TenantID) || !validPlanID(req.NodeID) || !validPlanID(req.NamespaceID) || !nativeImportFormat(req.Format) || policyDigest(source) != req.SourceDigest || len(req.Selections) == 0 || len(req.Selections) > 128 || len(req.Subjects) == 0 || len(req.Subjects) > 1024 || len(req.Egresses) == 0 || len(req.Egresses) > 128 {
		return empty, ErrNativeImport
	}
	seen := map[NativeImportSubject]bool{}
	for _, s := range req.Subjects {
		if !routeHost(s.Source) || !validPlanID(s.InterfaceKey) || !validLinuxInterface(s.Device) || seen[s] {
			return empty, ErrNativeImport
		}
		seen[s] = true
	}
	ids := map[string]bool{}
	for _, e := range req.Egresses {
		if !validPlanID(e.ID) || !validPlanID(e.InterfaceKey) || !validLinuxInterface(e.Device) || ids[e.ID] {
			return empty, ErrNativeImport
		}
		ids[e.ID] = true
	}
	selected := map[string]bool{}
	for _, id := range req.Selections {
		if id == "" || len(id) > 256 || selected[id] {
			return empty, ErrNativeImport
		}
		selected[id] = true
	}
	var rules []NativeImportedRule
	var err error
	switch req.Format {
	case "uci-network.v1":
		rules, err = importUCIPolicy(req, source)
	case "opnsense-filter.v1":
		rules, err = importPFPolicy(req, source)
	case "bird-static.v1":
		rules, err = importBIRDPolicy(req, source)
	}
	if err != nil || len(rules) == 0 || len(rules) > 1024 {
		return empty, errors.Join(ErrNativeImport, err)
	}
	record := NativeImportRecord{Mode: "copy", Format: req.Format, NodeID: req.NodeID, NamespaceID: req.NamespaceID, SourceDigest: req.SourceDigest, Selections: slices.Clone(req.Selections), Subjects: slices.Clone(req.Subjects), RuleIDs: []string{}}
	mapping, _ := json.Marshal(req.Egresses)
	record.MappingDigest = policyDigest(mapping)
	for i := range rules {
		rules[i].ID = "import-" + policyDigest([]byte(req.TenantID + "\x00" + req.NodeID + "\x00" + req.NamespaceID + "\x00" + req.Format + "\x00" + rules[i].selector))[:32]
		record.RuleIDs = append(record.RuleIDs, rules[i].ID)
	}
	return mergeNativePolicyImport(req.TenantID, record, rules, req.ReplaceRuleIDs, base)
}

func importSubjects(req NativeImportRequest, source netip.Prefix, iface string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range req.Subjects {
		if iface != "" && iface != s.InterfaceKey {
			continue
		}
		if !source.IsValid() || source.Contains(s.Source.Addr()) {
			out = append(out, s.Source)
		}
	}
	if len(out) == 0 {
		return nil, ErrNativeImport
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int { return bytes.Compare(a.Addr().AsSlice(), b.Addr().AsSlice()) })
	return out, nil
}
func importEgress(req NativeImportRequest, key, device, gateway string, next netip.Addr) (string, error) {
	result := ""
	for _, e := range req.Egresses {
		if key != "" && key != e.InterfaceKey || device != "" && device != e.Device || gateway != "" && gateway != e.GatewayName || next.IsValid() && next != e.NextHop {
			continue
		}
		if result != "" {
			return "", ErrNativeImport
		}
		result = e.ID
	}
	if result == "" {
		return "", ErrNativeImport
	}
	return result, nil
}
