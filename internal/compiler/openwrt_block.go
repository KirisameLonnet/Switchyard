package compiler

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"

	"switchyard/internal/domain"
)

const OpenWrtForwardCapabilitiesSchema = "switchyard.openwrt-fw4-capabilities.v1"
const OpenWrtBlockReleaseCompiler = "switchyard.openwrt-block.release.v1"
const OpenWrtBlockReleaseSchema = "switchyard.openwrt-block-plan.v1"
const openWrtBlockNodeSchema = "switchyard.openwrt-block-node.v1"

type OpenWrtBlockCompilation struct {
	SchemaVersion string                   `json:"schemaVersion"`
	Inputs        domain.SnapshotManifest  `json:"inputs"`
	IR            domain.ResolvedPolicy    `json:"ir"`
	NativePlans   []OpenWrtBlockNativePlan `json:"nativePlans"`
	Steps         []domain.NativePlanStep  `json:"steps"`
	PlanHash      string                   `json:"planHash"`
}

type OpenWrtBlockNativePlan struct {
	NodeID      string                         `json:"nodeId"`
	NamespaceID string                         `json:"namespaceId"`
	Program     domain.OpenWrtForwardBlockPlan `json:"program"`
	Subjects    []string                       `json:"subjects"`
}

type OpenWrtBlockNodeArtifact struct {
	SchemaVersion string                  `json:"schemaVersion"`
	Inputs        domain.SnapshotManifest `json:"inputs"`
	IRDigest      string                  `json:"irSha256"`
	Steps         []domain.NativePlanStep `json:"steps"`
	Plan          OpenWrtBlockNativePlan  `json:"plan"`
}

type OpenWrtForwardCapabilities struct {
	Schema string                     `json:"schemaVersion"`
	Nodes  []OpenWrtForwardCapability `json:"nodes"`
}

type OpenWrtForwardCapability struct {
	NodeID                string                          `json:"nodeId"`
	NamespaceID           string                          `json:"namespaceId"`
	OwnerTenant           string                          `json:"ownerTenant"`
	System                string                          `json:"systemVersion"`
	Distribution          string                          `json:"distribution,omitempty"`
	Target                string                          `json:"target"`
	Lease                 domain.OpenWrtForwardLease      `json:"lease"`
	Expected              domain.OpenWrtForwardBlockPrior `json:"expected"`
	PreviousReceiptDigest string                          `json:"previousReceiptSha256,omitempty"`
	Remove                bool                            `json:"remove,omitempty"`
	NeutralClassifier     bool                            `json:"neutralClassifier,omitempty"`
}

// ValidOpenWrtForwardScope checks the identity that may own one root fw4 lease.
func ValidOpenWrtForwardScope(scope domain.NodeRecoveryScope) bool {
	return validPlanID(scope.NodeID) && validPlanID(scope.NamespaceID) && validPlanID(scope.TenantID)
}

func compileOpenWrtBlocks(tenant string, manifest domain.SnapshotManifest, byKind map[domain.SnapshotKind]domain.Snapshot,
	resolved domain.ResolvedPolicy,
) (OpenWrtBlockCompilation, error) {
	var empty OpenWrtBlockCompilation
	if manifest.CompilerVersion != OpenWrtBlockReleaseCompiler || !alwaysBlocks(resolved.Policy) {
		return empty, CompileDiagnostic{Code: "unsupported-capability", Field: "intent", Details: "OpenWrt fw4 v1 requires the all-block policy and its bound compiler"}
	}
	var inventory compileInventory
	if decodeBlockSnapshot(byKind[domain.SnapshotInventory], blockInventorySchema(), &inventory) != nil ||
		inventory.SchemaVersion != InventoryCompileSchema || !inventory.Complete {
		return empty, CompileDiagnostic{Code: "stale-input", Field: "inventory", Details: "complete ingress inventory is required"}
	}
	var capability OpenWrtForwardCapabilities
	if decodeBlockSnapshot(byKind[domain.SnapshotCapabilities], openWrtBlockCapabilitiesSchema(), &capability) != nil ||
		capability.Schema != OpenWrtForwardCapabilitiesSchema || len(capability.Nodes) == 0 || len(capability.Nodes) > maxPlanSteps {
		return empty, CompileDiagnostic{Code: "unsupported-capability", Field: "capabilities", Details: "verified OpenWrt fw4 observations are required"}
	}
	byNode := make(map[string]OpenWrtForwardCapability, len(capability.Nodes))
	for _, row := range capability.Nodes {
		if _, duplicate := byNode[row.NodeID]; duplicate || !ValidOpenWrtForwardScope(domain.NodeRecoveryScope{NodeID: row.NodeID, NamespaceID: row.NamespaceID, TenantID: row.OwnerTenant}) || !row.Lease.Valid() || !row.Expected.Valid() {
			return empty, CompileDiagnostic{Code: "ownership-conflict", NodeID: row.NodeID, Field: "capabilities.nodes", Details: "one verified root fw4 lease per node is required"}
		}
		if !validOpenWrtBuild(row.Distribution, row.System, row.Target) {
			return empty, CompileDiagnostic{Code: "unsupported-capability", NodeID: row.NodeID, Field: "capabilities.nodes", Details: unsupportedOpenWrtBuild(row.Distribution, row.System, row.Target)}
		}
		byNode[row.NodeID] = row
	}
	for _, ingress := range inventory.Ingress {
		if row, exists := byNode[ingress.NodeID]; exists && ingress.NamespaceID != row.NamespaceID {
			return empty, CompileDiagnostic{Code: "ownership-conflict", NodeID: ingress.NodeID, Field: "inventory.ingress", Details: "one root network namespace per OpenWrt node is required"}
		}
	}
	blocks, err := classifyBlockIngress(tenant, inventory.Ingress)
	if err != nil {
		return empty, err
	}
	for _, row := range capability.Nodes {
		scope := compileNodeScope{row.NodeID, row.NamespaceID}
		if row.OwnerTenant == tenant && row.Remove {
			if len(blocks[scope]) != 0 {
				return empty, CompileDiagnostic{Code: "ownership-conflict", NodeID: row.NodeID, Field: "inventory.ingress", Details: "removing a declaration requires an empty managed source set for its scope"}
			}
			blocks[scope] = nil
		}
	}
	if len(blocks) == 0 {
		return empty, CompileDiagnostic{Code: "stale-input", Field: "inventory.ingress", Details: "no scoped ingress or explicit removal"}
	}
	scopes := make([]compileNodeScope, 0, len(blocks))
	for scope := range blocks {
		scopes = append(scopes, scope)
	}
	slices.SortFunc(scopes, func(a, b compileNodeScope) int {
		return cmp.Or(cmp.Compare(a.node, b.node), cmp.Compare(a.namespace, b.namespace))
	})
	plans := make([]OpenWrtBlockNativePlan, 0, len(scopes))
	steps := make([]domain.NativePlanStep, 0, len(scopes))
	for _, scope := range scopes {
		row, ok := byNode[scope.node]
		if !ok || row.OwnerTenant != tenant || row.NamespaceID != scope.namespace {
			return empty, CompileDiagnostic{Code: "ownership-conflict", NodeID: scope.node, Field: "capabilities.nodes", Details: "ingress scope has no matching tenant fw4 lease"}
		}
		ingresses := blocks[scope]
		slices.SortFunc(ingresses, func(a, b domain.LinuxForwardBlock) int { return a.Source.Addr().Compare(b.Source.Addr()) })
		plan := OpenWrtBlockNativePlan{NodeID: scope.node, NamespaceID: scope.namespace,
			Program: domain.OpenWrtForwardBlockPlan{SchemaVersion: domain.OpenWrtForwardBlockVersion, Lease: row.Lease, Expected: row.Expected,
				PreviousReceiptDigest: row.PreviousReceiptDigest, Remove: row.Remove, NeutralClassifier: row.NeutralClassifier}}
		if row.Remove {
			plan.Program.SourcePrefixes = []netip.Prefix{}
			plan.Subjects = []string{}
		}
		for _, ingress := range ingresses {
			if ingress.Interface != row.Expected.L3Device {
				return empty, CompileDiagnostic{Code: "ownership-conflict", NodeID: scope.node, Field: "inventory.ingress", Details: "ingress does not match the observed netifd device"}
			}
			plan.Program.SourcePrefixes = append(plan.Program.SourcePrefixes, ingress.Source)
			plan.Subjects = append(plan.Subjects, ingress.SubjectID)
		}
		step, err := checkedOpenWrtBlockStep(plan)
		if err != nil {
			return empty, err
		}
		plans, steps = append(plans, plan), append(steps, step)
	}
	ir, err := json.Marshal(resolved)
	if err != nil {
		return empty, ErrCompile
	}
	identity, err := BindNativePlan(tenant, manifest, ir, steps)
	if err != nil {
		return empty, err
	}
	return OpenWrtBlockCompilation{SchemaVersion: OpenWrtBlockReleaseSchema, Inputs: manifest, IR: resolved,
		NativePlans: plans, Steps: identity.Steps, PlanHash: identity.Hash}, nil
}

func alwaysBlocks(policy domain.Policy) bool {
	return policy.Default != nil && policy.Default.Kind == domain.ActionBlock &&
		!slices.ContainsFunc(policy.Rules, func(rule domain.Rule) bool { return rule.Action.Kind != domain.ActionBlock })
}

func checkedOpenWrtBlockStep(plan OpenWrtBlockNativePlan) (domain.NativePlanStep, error) {
	var empty domain.NativePlanStep
	if !validPlanID(plan.NodeID) || !validPlanID(plan.NamespaceID) || len(RenderOpenWrtFW4Block(plan.Program)) == 0 ||
		len(plan.Subjects) != len(plan.Program.SourcePrefixes) ||
		slices.ContainsFunc(plan.Subjects, func(subject string) bool { return !validPlanID(subject) }) {
		return empty, ErrInvalidPlan
	}
	raw, err := json.Marshal(plan)
	if err != nil {
		return empty, ErrInvalidPlan
	}
	id := sha256.Sum256([]byte("switchyard/openwrt-forward-block/v1\x00" + plan.NodeID + "\x00" + plan.NamespaceID))
	digest := sha256.Sum256(raw)
	return domain.NativePlanStep{ID: hex.EncodeToString(id[:]), NodeID: plan.NodeID, Stage: domain.ProtectIngress,
		ArtifactDigest: hex.EncodeToString(digest[:])}, nil
}

func verifyOpenWrtBlockRelease(raw []byte, tenant, planHash string) (OpenWrtBlockCompilation, error) {
	var release OpenWrtBlockCompilation
	if !decodeCanonicalArtifact(raw, &release) || release.SchemaVersion != OpenWrtBlockReleaseSchema ||
		release.Inputs.CompilerVersion != OpenWrtBlockReleaseCompiler || release.PlanHash != planHash ||
		release.IR.TenantID != tenant || !alwaysBlocks(release.IR.Policy) ||
		len(release.NativePlans) == 0 || len(release.NativePlans) > maxPlanSteps {
		return OpenWrtBlockCompilation{}, ErrInvalidPlan
	}
	steps := make([]domain.NativePlanStep, 0, len(release.NativePlans))
	for i, plan := range release.NativePlans {
		step, err := checkedOpenWrtBlockStep(plan)
		if err != nil || i > 0 && release.NativePlans[i-1].NodeID >= plan.NodeID {
			return OpenWrtBlockCompilation{}, ErrInvalidPlan
		}
		steps = append(steps, step)
	}
	ir, err := json.Marshal(release.IR)
	if err != nil {
		return OpenWrtBlockCompilation{}, ErrInvalidPlan
	}
	bound, err := BindNativePlan(tenant, release.Inputs, ir, steps)
	if err != nil || bound.Hash != planHash || !sameNativeSteps(bound.Steps, release.Steps) {
		return OpenWrtBlockCompilation{}, ErrInvalidPlan
	}
	return release, nil
}

func ProjectOpenWrtBlockArtifact(raw []byte, tenant, node, namespace, planHash string) (OpenWrtBlockNodeArtifact, error) {
	var empty OpenWrtBlockNodeArtifact
	release, err := verifyOpenWrtBlockRelease(raw, tenant, planHash)
	if err != nil {
		return empty, err
	}
	i := slices.IndexFunc(release.NativePlans, func(p OpenWrtBlockNativePlan) bool {
		return p.NodeID == node && p.NamespaceID == namespace
	})
	if i < 0 {
		return empty, ErrInvalidPlan
	}
	ir, err := json.Marshal(release.IR)
	if err != nil {
		return empty, ErrInvalidPlan
	}
	digest := sha256.Sum256(ir)
	return OpenWrtBlockNodeArtifact{SchemaVersion: openWrtBlockNodeSchema, Inputs: release.Inputs,
		IRDigest: hex.EncodeToString(digest[:]), Steps: release.Steps, Plan: release.NativePlans[i]}, nil
}

func OpenWrtBlockReleaseScopes(raw []byte, tenant, planHash string) ([]RouteScope, error) {
	release, err := verifyOpenWrtBlockRelease(raw, tenant, planHash)
	if err != nil {
		return nil, err
	}
	scopes := make([]RouteScope, 0, len(release.NativePlans))
	for _, node := range release.NativePlans {
		scopes = append(scopes, RouteScope{NodeID: node.NodeID, NamespaceID: node.NamespaceID})
	}
	return scopes, nil
}

func VerifyScopedOpenWrtBlockArtifact(raw []byte, tenant, node, namespace, planHash string) (OpenWrtBlockNodeArtifact, error) {
	var artifact, empty OpenWrtBlockNodeArtifact
	if !decodeCanonicalArtifact(raw, &artifact) || artifact.SchemaVersion != openWrtBlockNodeSchema ||
		artifact.Inputs.CompilerVersion != OpenWrtBlockReleaseCompiler || artifact.Plan.NodeID != node || artifact.Plan.NamespaceID != namespace {
		return empty, ErrInvalidPlan
	}
	identity, err := bindNativePlanDigest(tenant, artifact.Inputs, artifact.IRDigest, artifact.Steps)
	if err != nil || identity.Hash != planHash || !sameNativeSteps(identity.Steps, artifact.Steps) {
		return empty, ErrInvalidPlan
	}
	step, err := checkedOpenWrtBlockStep(artifact.Plan)
	if err != nil || !slices.ContainsFunc(identity.Steps, func(candidate domain.NativePlanStep) bool { return sameNativeStep(candidate, step) }) {
		return empty, ErrInvalidPlan
	}
	return artifact, nil
}

func openWrtBlockCapabilitiesSchema() *intentJSONSchema {
	text := &intentJSONSchema{kind: intentString}
	lease := intentObjectSchema(map[string]intentJSONField{"leaseId": required(text), "networkInterface": required(text)})
	prior := intentObjectSchema(map[string]intentJSONField{
		"l3Device": required(text), "networkSha256": required(text), "firewallSha256": required(text),
		"definitionsSha256": required(text), "forwardJumpSha256": required(text), "activeChainSha256": required(text),
	})
	node := intentObjectSchema(map[string]intentJSONField{
		"nodeId": required(text), "namespaceId": required(text), "ownerTenant": required(text),
		"systemVersion": required(text), "distribution": optional(text), "target": required(text), "lease": required(lease), "expected": required(prior),
		"previousReceiptSha256": optional(text), "remove": optional(&intentJSONSchema{kind: intentBool}),
		"neutralClassifier": optional(&intentJSONSchema{kind: intentBool}),
	})
	return intentObjectSchema(map[string]intentJSONField{"schemaVersion": required(text), "nodes": required(arrayOf(node))})
}

// Empty distribution is the original v1 OpenWrt profile only. A derivative
// must name its distribution; a matching version number is insufficient.
func validOpenWrtBuild(distribution, version, target string) bool {
	return target == "x86/64" && ((distribution == "" || distribution == "OpenWrt") && version == "25.12.6" ||
		distribution == "ImmortalWrt" && version == "24.10.4")
}

// unsupportedOpenWrtBuild reports the exact detected build while keeping the
// accepted release list unchanged.
func unsupportedOpenWrtBuild(distribution, version, target string) string {
	if distribution == "" {
		distribution = "OpenWrt"
	}
	if version == "" {
		version = "unknown version"
	}
	if target == "" {
		target = "unknown target"
	}
	return fmt.Sprintf("detected %s %s %s is not in the supported list (OpenWrt 25.12.6 or ImmortalWrt 24.10.4, target x86/64); see docs/zh-CN/compatibility.md#固件升级与回退", distribution, version, target)
}
