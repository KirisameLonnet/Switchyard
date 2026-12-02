package compiler

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"net/netip"
	"reflect"
	"strconv"

	"switchyard/internal/domain"
)

// CompileOPNsenseDevicePolicyTargetProbe builds a fixed, uninstalled dry-run
// for the local lease catalogue. Device policy contents never enter this call.
func CompileOPNsenseDevicePolicyTargetProbe(challenge domain.DevicePolicyTargetChallenge, model domain.OPNsensePolicyModel) (domain.OPNsensePolicyProgram, error) {
	if !challenge.Valid() || (domain.NodeRecoveryScope{TenantID: model.TenantID, NodeID: model.NodeID, NamespaceID: model.NamespaceID}) != challenge.Scope {
		return domain.OPNsensePolicyProgram{}, domain.ErrDevicePolicyTargetProof
	}
	policy := domain.Policy{Default: &domain.Action{Kind: domain.ActionBlock}}
	return CompileOPNsensePolicyProgram(model.TenantID, policy, model)
}

// NeutralOPNsenseDevicePolicyAnchor accepts only the exact disabled lease row
// created by the native platform helper. Any additional or active owned row
// belongs to an earlier configuration and blocks a fresh registration.
func NeutralOPNsenseDevicePolicyAnchor(lease domain.OPNsensePolicyLease, rows []string) bool {
	if len(rows) != 1 || len(rows[0]) > 4096 {
		return false
	}
	decoder := xml.NewDecoder(bytes.NewBufferString(rows[0]))
	token, err := decoder.Token()
	root, ok := token.(xml.StartElement)
	if err != nil || !ok || root.Name.Local != "rule" || root.Name.Space != "" || len(root.Attr) != 1 ||
		root.Attr[0].Name != (xml.Name{Local: "uuid"}) || root.Attr[0].Value != lease.AnchorUUID {
		return false
	}
	node, err := readNativeXML([]byte(rows[0]))
	if err != nil {
		return false
	}
	fields, err := node.fields()
	if err != nil || len(fields) != 15 || !nativeOnlyFields(fields, "description", "sequence", "enabled", "action", "quick",
		"interface", "interfacenot", "direction", "ipprotocol", "protocol", "source_net", "source_not", "destination_net", "destination_not", "statetype") {
		return false
	}
	source, err := netip.ParsePrefix(fields["source_net"])
	return err == nil && routeHost(source) && validLinuxInterface(fields["interface"]) &&
		fields["description"] == "switchyard:"+lease.ID+":lease" && fields["sequence"] == strconv.FormatUint(uint64(lease.Sequence), 10) &&
		fields["enabled"] == "0" && fields["action"] == "block" && fields["quick"] == "1" && fields["interfacenot"] == "0" &&
		fields["direction"] == "in" && fields["ipprotocol"] == "inet" && fields["protocol"] == "any" && fields["source_not"] == "0" &&
		fields["destination_net"] == "any" && fields["destination_not"] == "0" && fields["statetype"] == "none"
}

func OPNsenseDevicePolicyTargetInputs(challenge domain.DevicePolicyTargetChallenge, observed domain.OPNsensePolicyPreparation) (domain.CompilationInputs, error) {
	var empty domain.CompilationInputs
	scope := challenge.Scope
	model := observed.Program.Model
	if !ValidOPNsensePolicyPreparation(observed) || !NeutralOPNsenseDevicePolicyAnchor(model.Lease, observed.OriginalRows) ||
		observed.CandidateGroupDigest != observed.ProtectionGroupDigest || observed.GroupBeforeDigest == observed.CandidateGroupDigest {
		return empty, domain.ErrDevicePolicyTargetProof
	}
	var group bytes.Buffer
	encoder := json.NewEncoder(&group)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(observed.OriginalRows) != nil || policyDigest(bytes.TrimSuffix(group.Bytes(), []byte("\n"))) != observed.GroupBeforeDigest {
		return empty, domain.ErrDevicePolicyTargetProof
	}
	probe, err := CompileOPNsenseDevicePolicyTargetProbe(challenge, model)
	if err != nil || !reflect.DeepEqual(probe, observed.Program) {
		return empty, domain.ErrDevicePolicyTargetProof
	}
	rows := make([]compileIngress, 0, len(model.Sources))
	for _, source := range model.Sources {
		rows = append(rows, compileIngress{TenantID: scope.TenantID, NodeID: scope.NodeID, NamespaceID: scope.NamespaceID,
			SubjectID: source.SubjectID, Interface: source.Device, Sources: []netip.Prefix{source.Source}})
	}
	inputs := blankDevicePolicyInputs(challenge, rows, OPNsensePolicyCapabilities{SchemaVersion: OPNsensePolicyCapabilitiesSchema, Preparation: observed})
	byKind := map[domain.SnapshotKind]domain.Snapshot{domain.SnapshotInventory: inputs.Inventory, domain.SnapshotCapabilities: inputs.Capabilities}
	if _, err := readOPNsensePolicyObservations(scope.TenantID, byKind); err != nil {
		return empty, domain.ErrDevicePolicyTargetProof
	}
	return inputs, nil
}
func blankDevicePolicyInputs(challenge domain.DevicePolicyTargetChallenge, rows []compileIngress, capabilities any) domain.CompilationInputs {
	scope := challenge.Scope
	snapshot := func(kind domain.SnapshotKind, value any) domain.Snapshot {
		raw, _ := json.Marshal(value)
		return domain.Snapshot{Kind: kind, Version: "device-template-" + challenge.ID, Digest: policyDigest(raw), Content: raw}
	}
	var sourceSchema = struct {
		SchemaVersion string   `json:"schemaVersion"`
		TenantID      string   `json:"tenantId"`
		Sources       []string `json:"sources"`
	}{RuleSourcesCompileSchema, scope.TenantID, []string{}}
	inputs := domain.CompilationInputs{
		TenantID: scope.TenantID, ResourceID: challenge.ResourceID, Generation: 1,
		Inventory:    snapshot(domain.SnapshotInventory, compileInventory{SchemaVersion: InventoryCompileSchema, Complete: true, Ingress: rows}),
		Capabilities: snapshot(domain.SnapshotCapabilities, capabilities),
		Sources:      snapshot(domain.SnapshotSources, sourceSchema),
	}
	return inputs
}
