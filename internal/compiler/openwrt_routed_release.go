package compiler

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"slices"

	"switchyard/internal/domain"
)

const OpenWrtRoutedCapabilitiesSchema = "switchyard.openwrt-routed-capabilities.v1"
const OpenWrtRoutedReleaseCompiler = "switchyard.openwrt-routed.release.v1"
const OpenWrtRoutedReleaseSchema = "switchyard.openwrt-routed-plan.v1"
const openWrtRoutedNodeSchema = "switchyard.openwrt-routed-node.v1"

type OpenWrtRoutedCapability struct {
	NodeID                string                          `json:"nodeId"`
	NamespaceID           string                          `json:"namespaceId"`
	OwnerTenant           string                          `json:"ownerTenant"`
	System                string                          `json:"systemVersion"`
	Distribution          string                          `json:"distribution,omitempty"`
	Target                string                          `json:"target"`
	EgressID              string                          `json:"egressId"`
	PreviousReceiptDigest string                          `json:"previousReceiptSha256"`
	Preparation           domain.OpenWrtRoutedPreparation `json:"preparation"`
}

type OpenWrtRoutedNativePlan struct {
	Capability OpenWrtRoutedCapability `json:"capability"`
	Subjects   []string                `json:"subjects"`
}

type OpenWrtRoutedCompilation struct {
	SchemaVersion string                  `json:"schemaVersion"`
	Inputs        domain.SnapshotManifest `json:"inputs"`
	IR            domain.ResolvedPolicy   `json:"ir"`
	NativePlan    OpenWrtRoutedNativePlan `json:"nativePlan"`
	Steps         []domain.NativePlanStep `json:"steps"`
	PlanHash      string                  `json:"planHash"`
}

type OpenWrtRoutedNodeArtifact struct {
	SchemaVersion string                  `json:"schemaVersion"`
	Inputs        domain.SnapshotManifest `json:"inputs"`
	IRDigest      string                  `json:"irSha256"`
	Plan          OpenWrtRoutedNativePlan `json:"plan"`
	Steps         []domain.NativePlanStep `json:"steps"`
}

func readOpenWrtRoutedObservations(tenant string, byKind map[domain.SnapshotKind]domain.Snapshot) (OpenWrtRoutedNativePlan, error) {
	var empty OpenWrtRoutedNativePlan
	var inventory compileInventory
	if decodeBlockSnapshot(byKind[domain.SnapshotInventory], blockInventorySchema(), &inventory) != nil ||
		inventory.SchemaVersion != InventoryCompileSchema || !inventory.Complete {
		return empty, CompileDiagnostic{Code: "stale-input", Field: "inventory", Details: "complete ingress inventory is required"}
	}
	var snapshot struct {
		SchemaVersion string                  `json:"schemaVersion"`
		Node          OpenWrtRoutedCapability `json:"node"`
	}
	if decodeBlockSnapshot(byKind[domain.SnapshotCapabilities], openWrtRoutedCapabilitiesSchema(), &snapshot) != nil ||
		snapshot.SchemaVersion != OpenWrtRoutedCapabilitiesSchema || !validOpenWrtRoutedCapability(tenant, snapshot.Node) {
		return empty, hostRouteUnsupported("capabilities", "OpenWrt routing requires one exact prepared root lease and its previous blocking receipt")
	}
	blocks, err := classifyBlockIngress(tenant, inventory.Ingress)
	if err != nil {
		return empty, err
	}
	capability := snapshot.Node
	scope := compileNodeScope{capability.NodeID, capability.NamespaceID}
	program := capability.Preparation.Program
	rows := blocks[scope]
	if len(blocks) != 1 || len(rows) != len(program.Sources) || slices.ContainsFunc(inventory.Ingress, func(row compileIngress) bool {
		return row.NodeID == scope.node && row.NamespaceID != scope.namespace
	}) {
		return empty, hostRouteUnsupported("inventory.ingress", "the prepared lease must cover the full tenant ingress in one OpenWrt root namespace")
	}
	slices.SortFunc(rows, func(a, b domain.LinuxForwardBlock) int { return a.Source.Addr().Compare(b.Source.Addr()) })
	plan := OpenWrtRoutedNativePlan{Capability: capability, Subjects: make([]string, len(rows))}
	for i, row := range rows {
		if row.Interface != program.Ingress || row.Source != program.Sources[i] {
			return empty, hostRouteUnsupported("inventory.ingress", "managed prefixes and devices must match the prepared lease exactly")
		}
		plan.Subjects[i] = row.SubjectID
	}
	return plan, nil
}

func validOpenWrtRoutedCapability(tenant string, c OpenWrtRoutedCapability) bool {
	p := c.Preparation
	if c.OwnerTenant != tenant || !ValidOpenWrtForwardScope(domain.NodeRecoveryScope{TenantID: tenant, NodeID: c.NodeID, NamespaceID: c.NamespaceID}) ||
		!validOpenWrtBuild(c.Distribution, c.System, c.Target) || !validPlanID(c.EgressID) || !validPathDigest(c.PreviousReceiptDigest) {
		return false
	}
	return ValidOpenWrtRoutedPreparation(p)
}

func ValidOpenWrtRoutedPreparation(p domain.OpenWrtRoutedPreparation) bool {
	if p.SchemaVersion != domain.OpenWrtRoutedProgramVersion || !p.Expected.Valid() || p.Expected.L3Device != p.Program.Ingress ||
		!validPathDigest(p.PathDigest) || !validPathDigest(p.RoutingDigest) || !validPathDigest(p.ReplyDigest) ||
		!validPathDigest(p.ClassifierJumpDigest) || !validPathDigest(p.ActiveClassifierDigest) || !validPathDigest(p.CandidateFW4Digest) {
		return false
	}
	fragment := RenderOpenWrtFW4Routed(p.Program)
	sum := sha256.Sum256(fragment)
	if len(fragment) == 0 || p.CandidateDefinitionsDigest != hex.EncodeToString(sum[:]) {
		return false
	}
	blocked := RenderOpenWrtFW4Block(OpenWrtRoutedBlockingBase(p))
	prior := sha256.Sum256(blocked)
	return len(blocked) != 0 && p.Expected.DefinitionsDigest == hex.EncodeToString(prior[:])
}

func OpenWrtRoutedBlockingBase(p domain.OpenWrtRoutedPreparation) domain.OpenWrtForwardBlockPlan {
	return domain.OpenWrtForwardBlockPlan{SchemaVersion: domain.OpenWrtForwardBlockVersion, Lease: p.Program.Lease,
		Expected: p.Expected, SourcePrefixes: p.Program.Sources, NeutralClassifier: true}
}

func checkOpenWrtRoutedPolicy(policy domain.Policy, native OpenWrtRoutedNativePlan) error {
	rules, err := orderedPolicyRules(policy)
	if err != nil || policy.Default.Kind != domain.ActionBlock {
		return hostRouteUnsupported("intent", "OpenWrt routing requires an ordered policy with a blocked default")
	}
	type packetPair struct{ source, destination netip.Addr }
	expected := make(map[packetPair]struct{}, len(native.Capability.Preparation.Program.Pairs))
	for _, pair := range native.Capability.Preparation.Program.Pairs {
		expected[packetPair{pair.Source, pair.Destination}] = struct{}{}
	}
	for _, rule := range rules {
		field := "intent.rules." + rule.ID
		if len(rule.Match.Protocols) != 0 || len(rule.Match.DestinationPorts) != 0 {
			return hostRouteUnsupported(field, "OpenWrt routing supports address-only rules in this profile")
		}
		if rule.Action.Kind == domain.ActionBlock {
			continue
		}
		if rule.Action.Egress != native.Capability.EgressID || len(rule.Action.Alternatives) != 0 ||
			rule.Match.NegateSources || rule.Match.NegateDestinations || len(rule.Match.Sources) == 0 || len(rule.Match.Sources) > 2 ||
			len(rule.Match.Destinations) == 0 || len(rule.Match.Destinations) > 2 {
			return hostRouteUnsupported(field, "OpenWrt routing requires exact host pairs for its one verified egress")
		}
		sameFamily := false
		for _, source := range rule.Match.Sources {
			for _, destination := range rule.Match.Destinations {
				if !routeHost(source) || !routeHost(destination) {
					return hostRouteUnsupported(field, "OpenWrt routing requires unicast host sources and destinations")
				}
				if source.Addr().BitLen() != destination.Addr().BitLen() {
					continue
				}
				sameFamily = true
				if _, ok := expected[packetPair{source.Addr(), destination.Addr()}]; !ok {
					return hostRouteUnsupported(field, "the rule names a pair outside the verified native lease")
				}
			}
		}
		if !sameFamily {
			return hostRouteUnsupported(field, "the rule has no same-family host pairs")
		}
	}
	for pair := range expected {
		selected, _, err := matchedPolicyAction(*policy.Default, rules, domain.Flow{Source: pair.source, Destination: pair.destination})
		if err != nil || selected.Kind != domain.ActionRoute || selected.Egress != native.Capability.EgressID {
			return hostRouteUnsupported("intent", "a prepared host pair is blocked or absent in the effective policy")
		}
	}
	return nil
}

func VerifyOpenWrtRoutedRelease(raw []byte, tenant, planHash string) (OpenWrtRoutedCompilation, error) {
	var empty, release OpenWrtRoutedCompilation
	if len(raw) > maxPlanIRBytes || !decodeCanonicalArtifact(raw, &release) || release.SchemaVersion != OpenWrtRoutedReleaseSchema ||
		release.Inputs.CompilerVersion != OpenWrtRoutedReleaseCompiler || release.PlanHash != planHash || release.IR.TenantID != tenant ||
		!validOpenWrtRoutedNativePlan(tenant, release.NativePlan) ||
		checkOpenWrtRoutedPolicy(release.IR.Policy, release.NativePlan) != nil {
		return empty, ErrInvalidPlan
	}
	identity, err := bindOpenWrtRoutedPlan(tenant, release.Inputs, release.IR, release.NativePlan)
	if err != nil || identity.Hash != planHash || !sameNativeSteps(identity.Steps, release.Steps) {
		return empty, ErrInvalidPlan
	}
	return release, nil
}

func validOpenWrtRoutedNativePlan(tenant string, p OpenWrtRoutedNativePlan) bool {
	return validOpenWrtRoutedCapability(tenant, p.Capability) && len(p.Subjects) == len(p.Capability.Preparation.Program.Sources) &&
		!slices.ContainsFunc(p.Subjects, func(v string) bool { return !validPlanID(v) })
}

func ProjectOpenWrtRoutedArtifact(raw []byte, scope domain.NodeRecoveryScope, planHash string) (OpenWrtRoutedNodeArtifact, error) {
	var empty OpenWrtRoutedNodeArtifact
	release, err := VerifyOpenWrtRoutedRelease(raw, scope.TenantID, planHash)
	if err != nil || release.NativePlan.Capability.NodeID != scope.NodeID || release.NativePlan.Capability.NamespaceID != scope.NamespaceID {
		return empty, ErrInvalidPlan
	}
	ir, err := json.Marshal(release.IR)
	if err != nil {
		return empty, ErrInvalidPlan
	}
	sum := sha256.Sum256(ir)
	return OpenWrtRoutedNodeArtifact{SchemaVersion: openWrtRoutedNodeSchema, Inputs: release.Inputs, IRDigest: hex.EncodeToString(sum[:]),
		Plan: release.NativePlan, Steps: release.Steps}, nil
}

func VerifyScopedOpenWrtRoutedArtifact(raw []byte, scope domain.NodeRecoveryScope, planHash string) (OpenWrtRoutedNodeArtifact, error) {
	var empty, artifact OpenWrtRoutedNodeArtifact
	if len(raw) > maxPlanIRBytes || !decodeCanonicalArtifact(raw, &artifact) || artifact.SchemaVersion != openWrtRoutedNodeSchema ||
		artifact.Inputs.CompilerVersion != OpenWrtRoutedReleaseCompiler || !validOpenWrtRoutedNativePlan(scope.TenantID, artifact.Plan) ||
		artifact.Plan.Capability.NodeID != scope.NodeID || artifact.Plan.Capability.NamespaceID != scope.NamespaceID {
		return empty, ErrInvalidPlan
	}
	steps, err := openWrtRoutedSteps(artifact.Plan)
	if err != nil {
		return empty, err
	}
	identity, err := bindNativePlanDigest(scope.TenantID, artifact.Inputs, artifact.IRDigest, steps)
	if err != nil || identity.Hash != planHash || !sameNativeSteps(identity.Steps, artifact.Steps) {
		return empty, ErrInvalidPlan
	}
	return artifact, nil
}

func explainOpenWrtRoutedTraffic(raw []byte, tenant, hash string, packet CompiledPacket) (CompiledTrafficExplanation, error) {
	var empty CompiledTrafficExplanation
	release, err := VerifyOpenWrtRoutedRelease(raw, tenant, hash)
	if err != nil {
		return empty, err
	}
	c := release.NativePlan.Capability
	p := c.Preparation.Program
	if c.NodeID != packet.NodeID || c.NamespaceID != packet.NamespaceID || p.Ingress != packet.Interface {
		return empty, ErrUnprovenIngress
	}
	index := slices.IndexFunc(p.Sources, func(prefix netip.Prefix) bool { return prefix.Contains(packet.Flow.Source) })
	if index < 0 || release.NativePlan.Subjects[index] != packet.SubjectID {
		return empty, ErrUnprovenIngress
	}
	result, err := explainPolicy(hash, release.Inputs, release.IR, packet)
	if err != nil {
		return empty, err
	}
	chain := "swy_" + p.Lease.LeaseID
	for i, pair := range p.Pairs {
		if pair.Source == packet.Flow.Source && pair.Destination == packet.Flow.Destination {
			result.Disposition, result.Reason = domain.ActionRoute, domain.ReasonRouted
			result.OpenWrtRoute = &pair
			result.NativeRules = []CompiledRuleReference{{"prerouting", "fw4", chain + "_cls", i + 1}, {"forward", "fw4", chain, i + 1}}
			return result, nil
		}
	}
	result.NativeRules = []CompiledRuleReference{{"forward", "fw4", chain, len(p.Pairs) + index + 1}}
	return result, nil
}

func compileOpenWrtRoutedRelease(tenant string, inputs domain.SnapshotManifest, byKind map[domain.SnapshotKind]domain.Snapshot,
	ir domain.ResolvedPolicy,
) (OpenWrtRoutedCompilation, error) {
	var empty OpenWrtRoutedCompilation
	if inputs.CompilerVersion != OpenWrtRoutedReleaseCompiler {
		return empty, ErrCompile
	}
	plan, err := readOpenWrtRoutedObservations(tenant, byKind)
	if err != nil {
		return empty, err
	}
	if err := checkOpenWrtRoutedPolicy(ir.Policy, plan); err != nil {
		return empty, err
	}
	identity, err := bindOpenWrtRoutedPlan(tenant, inputs, ir, plan)
	if err != nil {
		return empty, err
	}
	return OpenWrtRoutedCompilation{SchemaVersion: OpenWrtRoutedReleaseSchema, Inputs: inputs, IR: ir, NativePlan: plan,
		Steps: identity.Steps, PlanHash: identity.Hash}, nil
}

func bindOpenWrtRoutedPlan(tenant string, inputs domain.SnapshotManifest, ir domain.ResolvedPolicy, native OpenWrtRoutedNativePlan) (domain.NativePlanIdentity, error) {
	steps, err := openWrtRoutedSteps(native)
	if err != nil {
		return domain.NativePlanIdentity{}, ErrInvalidPlan
	}
	encodedIR, err := json.Marshal(ir)
	if err != nil {
		return domain.NativePlanIdentity{}, ErrInvalidPlan
	}
	return BindNativePlan(tenant, inputs, encodedIR, steps)
}

func openWrtRoutedSteps(native OpenWrtRoutedNativePlan) ([]domain.NativePlanStep, error) {
	encodedPlan, err := json.Marshal(native)
	if err != nil {
		return nil, ErrInvalidPlan
	}
	c := native.Capability
	step := func(stage domain.NativeStage, digest string) domain.NativePlanStep {
		id := sha256.Sum256([]byte("switchyard/openwrt-routed/v1\x00" + c.NodeID + "\x00" + c.NamespaceID + "\x00" + string(stage)))
		return domain.NativePlanStep{ID: hex.EncodeToString(id[:]), NodeID: c.NodeID, Stage: stage, ArtifactDigest: digest}
	}
	egress := step(domain.PrepareEgress, c.Preparation.RoutingDigest)
	reply := step(domain.PrepareReturn, c.Preparation.ReplyDigest)
	guard := step(domain.ProtectIngress, c.PreviousReceiptDigest)
	sum := sha256.Sum256(encodedPlan)
	activation := step(domain.ActivateIngress, hex.EncodeToString(sum[:]))
	activation.Prerequisites = []string{egress.ID, reply.ID, guard.ID}
	return []domain.NativePlanStep{egress, reply, guard, activation}, nil
}

func openWrtRoutedCapabilitiesSchema() *intentJSONSchema {
	text, number := &intentJSONSchema{kind: intentString}, &intentJSONSchema{kind: intentNumber}
	lease := intentObjectSchema(map[string]intentJSONField{"leaseId": required(text), "networkInterface": required(text)})
	pair := intentObjectSchema(map[string]intentJSONField{"source": required(text), "destination": required(text), "gateway": required(text)})
	program := intentObjectSchema(map[string]intentJSONField{
		"schemaVersion": required(text), "lease": required(lease), "ingress": required(text), "egress": required(text),
		"mark": required(number), "mask": required(number), "sources": required(arrayOf(text)), "pairs": required(arrayOf(pair)),
	})
	prior := intentObjectSchema(map[string]intentJSONField{
		"l3Device": required(text), "networkSha256": required(text), "firewallSha256": required(text),
		"definitionsSha256": required(text), "forwardJumpSha256": required(text), "activeChainSha256": required(text),
	})
	preparation := intentObjectSchema(map[string]intentJSONField{
		"schemaVersion": required(text), "program": required(program), "expected": required(prior), "pathSha256": required(text),
		"routingSha256": required(text), "replySha256": required(text), "classifierJumpSha256": required(text), "activeClassifierSha256": required(text),
		"candidateDefinitionsSha256": required(text), "candidateFW4Sha256": required(text),
	})
	node := intentObjectSchema(map[string]intentJSONField{
		"nodeId": required(text), "namespaceId": required(text), "ownerTenant": required(text), "systemVersion": required(text),
		"target": required(text), "distribution": optional(text), "egressId": required(text), "previousReceiptSha256": required(text), "preparation": required(preparation),
	})
	return intentObjectSchema(map[string]intentJSONField{"schemaVersion": required(text), "node": required(node)})
}
