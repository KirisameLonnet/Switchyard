package compiler

import (
	"encoding/json"
	"net/netip"
	"slices"
	"unicode/utf8"

	"switchyard/internal/domain"
)

const MaxEgressTargetIntentBytes = 256 << 10

func ParseEgressTargetIntent(tenant string, raw []byte) (domain.EgressTargetIntent, error) {
	var empty domain.EgressTargetIntent
	if len(raw) == 0 || len(raw) > MaxEgressTargetIntentBytes || !utf8.Valid(raw) || !validJSONStringUnicode(raw) || validateSnapshotJSON(raw, egressTargetSchema()) != nil {
		return empty, domain.ErrEgressTarget
	}
	var result domain.EgressTargetIntent
	if json.Unmarshal(raw, &result) != nil || result.TenantID != tenant {
		return empty, domain.ErrEgressTarget
	}
	return result.Canonical()
}

// ResolveEgressTarget uses the same complete candidate validation as the
// catalogue. The caller must pin source generations and real signed interface
// facts; these values alone are neither credentials nor reachability proof.
func ResolveEgressTarget(intent domain.EgressTargetIntent, facts domain.EgressInterfaceFacts, input domain.CompilationInputs) (domain.ResolvedEgressTarget, error) {
	var empty domain.ResolvedEgressTarget
	intent, err := intent.Canonical()
	if err != nil {
		return empty, err
	}
	facts, err = facts.Canonical()
	if err != nil || facts.Reference != intent.Interface || facts.ConfirmationRevision != intent.ConfirmationRevision {
		return empty, domain.ErrEgressTarget
	}
	if input.TenantID != intent.TenantID || input.ResourceID != intent.Input.ResourceID || input.Generation != intent.Input.Generation {
		return empty, CompileDiagnostic{Code: "stale-input", Field: "egress.input", Details: "the exact frozen input generation is unavailable"}
	}
	raw, err := json.Marshal(input)
	if err != nil || objectLibraryDigest(raw) != intent.Input.Digest {
		return empty, CompileDiagnostic{Code: "stale-input", Field: "egress.input", Details: "the frozen input digest does not match"}
	}
	if err := ValidateCompilationRoleReservation(input); err != nil {
		return empty, err
	}
	seed, err := json.Marshal(map[string]any{"schemaVersion": IntentSnapshotSchemaVersion, "tenantId": intent.TenantID, "defaultAction": map[string]string{"kind": "block"}, "rules": []string{}, "addressGroups": []string{}})
	if err != nil {
		return empty, domain.ErrEgressTarget
	}
	backend, err := ReleaseCompilerVersion(input.Capabilities)
	if err != nil {
		return empty, err
	}
	snapshots := []domain.Snapshot{{Kind: domain.SnapshotIntent, Version: "egress-candidate-validation", Digest: objectLibraryDigest(seed), Content: seed}, input.Inventory, input.Capabilities, input.Sources}
	rows, err := InventoryEgressCatalog(intent.TenantID, backend, snapshots)
	if err != nil {
		return empty, err
	}

	result := domain.ResolvedEgressTarget{Intent: intent, Interface: facts, Endpoints: []domain.ResolvedEgressEndpoint{}}
	for _, ref := range intent.Targets {
		var selected []domain.InventoryEgressCandidate
		for _, candidate := range rows {
			if candidate.NodeID == intent.Interface.Scope.NodeID && candidate.NamespaceID == intent.Interface.Scope.NamespaceID && candidate.SubjectID == ref.SubjectID && candidate.EgressID == ref.CandidateID && candidate.Family == ref.Family && candidate.LeaseID == ref.LeaseID {
				selected = append(selected, candidate)
			}
		}
		if len(selected) != 1 {
			return empty, CompileDiagnostic{Code: "ambiguous-identity", Field: "egress.targets", Details: "the selected scoped native candidate is missing or ambiguous"}
		}
		row := selected[0]
		endpoint := domain.ResolvedEgressEndpoint{Reference: ref, Platform: row.Platform, NativeInterface: row.NativeInterface, NativeConfigurationID: row.NativeConfigurationID, Gateway: row.Gateway, FrozenAvailability: row.Availability}
		if err := checkEgressEndpoint(facts, endpoint); err != nil {
			return empty, err
		}
		result.Endpoints = append(result.Endpoints, endpoint)
	}
	return result, nil
}

func checkEgressEndpoint(facts domain.EgressInterfaceFacts, endpoint domain.ResolvedEgressEndpoint) error {
	invalid := CompileDiagnostic{Code: "ambiguous-identity", Field: "egress.interface", Details: "the candidate does not identify the confirmed native interface and family"}
	if !endpoint.Reference.Valid() || endpoint.NativeInterface != facts.NativeName || !slices.Contains(facts.AddressFamilies, endpoint.Reference.Family) {
		return invalid
	}
	switch facts.Reference.Source.Kind {
	case domain.InventoryLinuxNetlink:
		if endpoint.Platform != "linux" || endpoint.Reference.SubjectID != "" || endpoint.NativeConfigurationID != "" || !validLinuxInterface(endpoint.NativeInterface) {
			return invalid
		}
	case domain.InventoryOPNsenseConfigd:
		if endpoint.Platform != "opnsense" || endpoint.Reference.SubjectID == "" || facts.NativeConfigurationID == "" || endpoint.NativeConfigurationID != facts.NativeConfigurationID || endpoint.Gateway == "" {
			return invalid
		}
	default:
		return CompileDiagnostic{Code: "unsupported-capability", Field: "egress.interface.source", Details: "this native source has no supported egress candidate projection"}
	}
	if endpoint.Gateway != "" {
		gateway, err := netip.ParseAddr(endpoint.Gateway)
		if err != nil || !validAddress(gateway) || gateway.String() != endpoint.Gateway || gateway.Is4() != (endpoint.Reference.Family == "ipv4") {
			return invalid
		}
	}
	if endpoint.FrozenAvailability != "available" && endpoint.FrozenAvailability != "unavailable" && endpoint.FrozenAvailability != "unknown" {
		return CompileDiagnostic{Code: "unsupported-capability", Field: "egress.availability", Details: "unknown frozen availability version"}
	}
	return nil
}

func egressTargetSchema() *intentJSONSchema {
	text := &intentJSONSchema{kind: intentString}
	number := &intentJSONSchema{kind: intentNumber}
	fields := func(names ...string) map[string]intentJSONField {
		result := map[string]intentJSONField{}
		for _, name := range names {
			result[name] = required(text)
		}
		return result
	}
	ref := intentObjectSchema(map[string]intentJSONField{"scope": required(intentObjectSchema(fields("tenantId", "nodeId", "namespaceId", "ingressPointId"))), "source": required(intentObjectSchema(fields("kind", "nativeKey"))), "interfaceId": required(text)})
	selection := fields("candidateId", "leaseId", "family")
	selection["subjectId"] = optional(text)
	root := fields("schemaVersion", "tenantId", "egressId")
	root["alias"] = optional(text)
	input := fields("resourceId", "digest")
	input["generation"] = required(number)
	root["input"] = required(intentObjectSchema(input))
	root["interface"] = required(ref)
	root["confirmationRevision"] = required(number)
	root["targets"] = required(arrayOf(intentObjectSchema(selection)))
	return intentObjectSchema(root)
}
