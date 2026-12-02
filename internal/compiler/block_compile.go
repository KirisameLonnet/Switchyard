package compiler

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"

	"switchyard/internal/domain"
)

const (
	InventoryCompileSchema    = "switchyard.compile-inventory.v1"
	CapabilitiesCompileSchema = "switchyard.compile-capabilities.v1"
	RuleSourcesCompileSchema  = "switchyard.compile-rule-sources.v1"
)

var ErrCompile = errors.New("cannot compile intent")

type CompileDiagnostic struct {
	Code    string `json:"code"`
	Field   string `json:"field,omitempty"`
	NodeID  string `json:"nodeId,omitempty"`
	Details string `json:"details"`
}

func (d CompileDiagnostic) Error() string {
	return fmt.Sprintf("%s: %s %s: %s", ErrCompile, d.Code, d.Field, d.Details)
}

func (d CompileDiagnostic) Unwrap() error { return ErrCompile }

type LinuxBlockCompilation struct {
	Inputs      domain.SnapshotManifest `json:"inputs"`
	IR          domain.ResolvedPolicy   `json:"ir"`
	NativePlans []LinuxBlockNativePlan  `json:"nativePlans"`
	Steps       []domain.NativePlanStep `json:"steps"`
	PlanHash    string                  `json:"planHash"`
}

type LinuxBlockNativePlan struct {
	Program  domain.LinuxBlockProgram `json:"program"`
	NFTBatch json.RawMessage          `json:"nftBatch"`
}

// VerifyLinuxBlockProgram selects exactly one compiled node program after
// reconstructing the complete plan identity. authorizedHash must come from
// the execution authority. It is not read from the supplied artifact.
func VerifyLinuxBlockProgram(tenant, node, namespace, authorizedHash string, candidate LinuxBlockCompilation) (domain.LinuxBlockProgram, error) {
	empty := domain.LinuxBlockProgram{}
	if !validPathDigest(authorizedHash) || candidate.PlanHash != authorizedHash || candidate.IR.TenantID != tenant ||
		len(candidate.NativePlans) == 0 || len(candidate.NativePlans) > maxPlanSteps {
		return empty, ErrInvalidPlan
	}
	policy := candidate.IR.Policy
	if policy.Default == nil || policy.Default.Kind != domain.ActionBlock {
		return empty, ErrInvalidPlan
	}
	for _, rule := range policy.Rules {
		if rule.Action.Kind != domain.ActionBlock {
			return empty, ErrInvalidPlan
		}
	}
	steps := make([]domain.NativePlanStep, 0, len(candidate.NativePlans))
	selected := empty
	for _, plan := range candidate.NativePlans {
		p := plan.Program
		if (p.Scope != nil) != (candidate.Inputs.CompilerVersion == LinuxScopedBlockReleaseCompiler) {
			return empty, ErrInvalidPlan
		}
		step, err := checkedLinuxBlockStep(plan)
		if err != nil {
			return empty, ErrInvalidPlan
		}
		steps = append(steps, step)
		if p.NodeID == node && p.NetworkNamespaceID == namespace {
			selected = p
			selected.Drop = slices.Clone(p.Drop)
			if p.Scope != nil {
				scope, err := p.Scope.Canonical()
				if err != nil {
					return empty, ErrInvalidPlan
				}
				selected.Scope = &scope
			}
		}
	}
	ir, err := json.Marshal(candidate.IR)
	if err != nil || selected.NodeID == "" {
		return empty, ErrInvalidPlan
	}
	identity, err := BindNativePlan(tenant, candidate.Inputs, ir, steps)
	if err != nil || identity.Hash != authorizedHash || !sameNativeSteps(identity.Steps, candidate.Steps) {
		return empty, ErrInvalidPlan
	}
	return selected, nil
}

func checkedLinuxBlockStep(plan LinuxBlockNativePlan) (domain.NativePlanStep, error) {
	empty := domain.NativePlanStep{}
	p := plan.Program
	if !validPlanID(p.NodeID) || !validPlanID(p.NetworkNamespaceID) || !validPlanID(p.NFTVersion) ||
		!validPlanID(p.LeaseID) || !validPathDigest(p.ExpectedBaseDigest) || len(p.Drop) == 0 || len(p.Drop) > 4096 {
		return empty, ErrInvalidPlan
	}
	for _, rule := range p.Drop {
		if !validPlanID(rule.SubjectID) || !validLinuxInterface(rule.Interface) ||
			!rule.Source.IsValid() || rule.Source != rule.Source.Masked() || !validAddress(rule.Source.Addr()) {
			return empty, ErrInvalidPlan
		}
	}
	canonical, err := RenderLinuxBlockNFT(p)
	var actual bytes.Buffer
	if err != nil || json.Compact(&actual, plan.NFTBatch) != nil || !bytes.Equal(canonical, actual.Bytes()) {
		return empty, ErrInvalidPlan
	}
	return bindLinuxBlockArtifact(LinuxBlockNativePlan{Program: p, NFTBatch: canonical})
}

type compileInventory struct {
	SchemaVersion string                  `json:"schemaVersion"`
	Complete      bool                    `json:"complete"`
	Ingress       []compileIngress        `json:"ingress"`
	Scope         *domain.LinuxBlockScope `json:"scope,omitempty"`
}

type compileIngress struct {
	TenantID    string         `json:"tenantId"`
	SubjectID   string         `json:"subjectId"`
	NodeID      string         `json:"nodeId"`
	NamespaceID string         `json:"namespaceId"`
	Interface   string         `json:"interface"`
	Sources     []netip.Prefix `json:"sources"`
}

type compileCapabilities struct {
	SchemaVersion string                 `json:"schemaVersion"`
	Nodes         []compileNFTAttachment `json:"nodes"`
}

type compileNFTAttachment struct {
	NodeID      string `json:"nodeId"`
	NamespaceID string `json:"namespaceId"`
	Platform    string `json:"platform"`
	NFTVersion  string `json:"nftVersion"`
	InetForward bool   `json:"inetForward"`
	OwnerTenant string `json:"ownerTenant"`
	LeaseID     string `json:"leaseId"`
	Table       string `json:"table"`
	Chain       string `json:"chain"`
	BaseDigest  string `json:"baseDigest"`
}

type legacyRuleSources struct {
	SchemaVersion string   `json:"schemaVersion"`
	TenantID      string   `json:"tenantId"`
	Sources       []string `json:"sources"`
}

type compileNodeScope struct{ node, namespace string }
type compileIngressKey struct {
	scope         compileNodeScope
	interfaceName string
}

// compileLinuxBlocks lowers an all-block intent into owned forwarding chains.
func compileLinuxBlocks(tenant string, manifest domain.SnapshotManifest, byKind map[domain.SnapshotKind]domain.Snapshot, resolved domain.ResolvedPolicy) (LinuxBlockCompilation, error) {
	var empty LinuxBlockCompilation
	policy := resolved.Policy
	if policy.Default == nil || policy.Default.Kind != domain.ActionBlock {
		return empty, CompileDiagnostic{Code: "unsupported-capability", Field: "intent.defaultAction", Details: "route lowering is unavailable"}
	}
	for _, rule := range policy.Rules {
		if rule.Action.Kind != domain.ActionBlock {
			return empty, CompileDiagnostic{Code: "unsupported-capability", Field: "intent.rules." + rule.ID, Details: "route lowering is unavailable"}
		}
	}

	var inventory compileInventory
	var capabilities compileCapabilities
	invSchema := blockInventorySchema()
	expectedInventory, expectedCapabilities := InventoryCompileSchema, CapabilitiesCompileSchema
	scoped := manifest.CompilerVersion == LinuxScopedBlockReleaseCompiler
	if scoped {
		invSchema = scopedBlockInventorySchema()
		expectedInventory, expectedCapabilities = ScopedBlockInventorySchema, ScopedBlockCapabilitiesSchema
	}
	if err := decodeBlockSnapshot(byKind[domain.SnapshotInventory], invSchema, &inventory); err != nil ||
		inventory.SchemaVersion != expectedInventory || !inventory.Complete || scoped && (inventory.Scope == nil || !inventory.Scope.Valid()) || !scoped && inventory.Scope != nil {
		return empty, CompileDiagnostic{Code: "stale-input", Field: "inventory", Details: "complete ingress inventory is required"}
	}
	if err := decodeBlockSnapshot(byKind[domain.SnapshotCapabilities], blockCapabilitiesSchema(), &capabilities); err != nil ||
		capabilities.SchemaVersion != expectedCapabilities {
		return empty, CompileDiagnostic{Code: "unsupported-capability", Field: "capabilities", Details: "unknown capability snapshot"}
	}
	blocks, err := blockClassifications(tenant, inventory.Ingress)
	if err != nil {
		return empty, err
	}
	native, steps, err := lowerLinuxBlocks(tenant, blocks, capabilities.Nodes, inventory.Scope)
	if err != nil {
		return empty, err
	}
	ir, err := json.Marshal(resolved)
	if err != nil {
		return empty, CompileDiagnostic{Code: "invalid-intent", Details: "cannot serialize resolved intent"}
	}
	identity, err := BindNativePlan(tenant, manifest, ir, steps)
	if err != nil {
		return empty, err
	}
	return LinuxBlockCompilation{Inputs: manifest, IR: resolved, NativePlans: native, Steps: identity.Steps, PlanHash: identity.Hash}, nil
}

// freezeCompileInputs retains the exact bytes checked by the manifest and decoders.
func freezeCompileInputs(tenant, version string, snapshots []domain.Snapshot) (domain.SnapshotManifest, map[domain.SnapshotKind]domain.Snapshot, domain.IntentAnalysis, error) {
	manifest, byKind, analysis, err := freezeCompilationSnapshots(tenant, version, snapshots)
	if err != nil {
		return domain.SnapshotManifest{}, nil, domain.IntentAnalysis{}, err
	}
	if err := validateDNSForRelease(analysis, version, byKind[domain.SnapshotCapabilities]); err != nil {
		return domain.SnapshotManifest{}, nil, domain.IntentAnalysis{}, err
	}
	return manifest, byKind, analysis, nil
}

func freezeCompilationSnapshots(tenant, version string, snapshots []domain.Snapshot) (domain.SnapshotManifest, map[domain.SnapshotKind]domain.Snapshot, domain.IntentAnalysis, error) {
	frozen := slices.Clone(snapshots)
	for i := range frozen {
		if len(frozen[i].Content) == 0 || len(frozen[i].Content) > MaxIntentSnapshotBytes {
			return domain.SnapshotManifest{}, nil, domain.IntentAnalysis{}, CompileDiagnostic{Code: "invalid-intent", Field: string(frozen[i].Kind), Details: "snapshot size is invalid"}
		}
		frozen[i].Content = slices.Clone(frozen[i].Content)
	}
	manifest, err := BuildSnapshotManifest(version, frozen)
	if err != nil {
		return domain.SnapshotManifest{}, nil, domain.IntentAnalysis{}, CompileDiagnostic{Code: "stale-input", Details: err.Error()}
	}
	byKind := make(map[domain.SnapshotKind]domain.Snapshot, len(frozen))
	for _, snapshot := range frozen {
		byKind[snapshot.Kind] = snapshot
	}
	pins, err := readCompileRuleSources(tenant, byKind[domain.SnapshotSources])
	if err != nil {
		return domain.SnapshotManifest{}, nil, domain.IntentAnalysis{}, err
	}
	analysis, err := analyzePolicyDraftSnapshot(tenant, byKind[domain.SnapshotIntent], pins)
	if err != nil {
		return domain.SnapshotManifest{}, nil, domain.IntentAnalysis{}, CompileDiagnostic{Code: "invalid-intent", Field: "intent", Details: err.Error()}
	}
	return manifest, byKind, analysis, nil
}

func blockClassifications(tenant string, inventory []compileIngress) (map[compileNodeScope][]domain.LinuxForwardBlock, error) {
	blocks, err := classifyBlockIngress(tenant, inventory)
	if err == nil && len(blocks) == 0 {
		err = CompileDiagnostic{Code: "stale-input", Field: "inventory.ingress", Details: "no scoped ingress role"}
	}
	return blocks, err
}

func classifyBlockIngress(tenant string, inventory []compileIngress) (map[compileNodeScope][]domain.LinuxForwardBlock, error) {
	if inventory == nil || len(inventory) > 1024 {
		return nil, CompileDiagnostic{Code: "stale-input", Field: "inventory.ingress", Details: "ingress inventory is missing or exceeds the supported bound"}
	}
	type observedPrefix struct {
		tenant, subject string
		prefix          netip.Prefix
	}
	observed := make(map[compileIngressKey][]observedPrefix)
	blocks := make(map[compileNodeScope][]domain.LinuxForwardBlock)
	total := 0
	for _, ingress := range inventory {
		if !validPlanID(ingress.TenantID) || !validPlanID(ingress.SubjectID) || !validPlanID(ingress.NodeID) ||
			!validPlanID(ingress.NamespaceID) || !validLinuxInterface(ingress.Interface) || len(ingress.Sources) == 0 ||
			len(ingress.Sources) > 4096-total {
			return nil, CompileDiagnostic{Code: "stale-input", Field: "inventory.ingress", Details: "ingress identity or source evidence is incomplete"}
		}
		total += len(ingress.Sources)
		scope := compileNodeScope{ingress.NodeID, ingress.NamespaceID}
		key := compileIngressKey{scope, ingress.Interface}
		for _, prefix := range ingress.Sources {
			if !prefix.IsValid() || prefix != prefix.Masked() || !validAddress(prefix.Addr()) {
				return nil, CompileDiagnostic{Code: "invalid-intent", NodeID: ingress.NodeID, Field: "inventory.ingress.sources", Details: "invalid or noncanonical source prefix"}
			}
			entry := observedPrefix{ingress.TenantID, ingress.SubjectID, prefix}
			duplicate := false
			for _, existing := range observed[key] {
				if existing == entry {
					duplicate = true
					break
				}
				if (entry.tenant == tenant || existing.tenant == tenant) &&
					(entry.tenant != existing.tenant || entry.subject != existing.subject) && existing.prefix.Overlaps(prefix) {
					return nil, CompileDiagnostic{Code: "ambiguous-identity", NodeID: ingress.NodeID, Field: "inventory.ingress.sources", Details: "physical ingress has overlapping source identities"}
				}
			}
			if duplicate {
				continue
			}
			observed[key] = append(observed[key], entry)
			if ingress.TenantID == tenant {
				blocks[scope] = append(blocks[scope], domain.LinuxForwardBlock{SubjectID: ingress.SubjectID, Interface: ingress.Interface, Source: prefix})
			}
		}
	}
	return blocks, nil
}

func lowerLinuxBlocks(tenant string, blocks map[compileNodeScope][]domain.LinuxForwardBlock, caps []compileNFTAttachment, destinationScope *domain.LinuxBlockScope) ([]LinuxBlockNativePlan, []domain.NativePlanStep, error) {
	byScope := make(map[compileNodeScope]compileNFTAttachment, len(caps))
	type attachment struct {
		scope        compileNodeScope
		table, chain string
	}
	owners := make(map[attachment]string)
	for _, capability := range caps {
		scope := compileNodeScope{capability.NodeID, capability.NamespaceID}
		key := attachment{scope, capability.Table, capability.Chain}
		if owner, found := owners[key]; found && owner != capability.OwnerTenant && (owner == tenant || capability.OwnerTenant == tenant) {
			return nil, nil, CompileDiagnostic{Code: "ownership-conflict", NodeID: scope.node, Field: "capabilities.nodes", Details: "multiple tenants claim the native chain"}
		}
		owners[key] = capability.OwnerTenant
		if capability.OwnerTenant != tenant {
			continue
		}
		if _, duplicate := byScope[scope]; duplicate {
			return nil, nil, CompileDiagnostic{Code: "ownership-conflict", NodeID: scope.node, Field: "capabilities.nodes", Details: "ambiguous chain lease"}
		}
		byScope[scope] = capability
	}
	ordered := make([]compileNodeScope, 0, len(blocks))
	for scope := range blocks {
		ordered = append(ordered, scope)
	}
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].node != ordered[j].node {
			return ordered[i].node < ordered[j].node
		}
		return ordered[i].namespace < ordered[j].namespace
	})
	programs := make([]LinuxBlockNativePlan, 0, len(ordered))
	steps := make([]domain.NativePlanStep, 0, len(ordered))
	for _, scope := range ordered {
		capability, exists := byScope[scope]
		if capability.Platform == "openwrt" {
			return nil, nil, CompileDiagnostic{Code: "unsupported-capability", NodeID: scope.node, Field: "capabilities.nodes.platform", Details: "OpenWrt requires a native UCI, netifd and fw4 installation plan"}
		}
		if !exists || capability.Platform != "linux" || !capability.InetForward || !validPlanID(capability.NFTVersion) {
			return nil, nil, CompileDiagnostic{Code: "unsupported-capability", NodeID: scope.node, Field: "capabilities.nodes.inetForward", Details: "verified nftables inet forwarding attachment is required"}
		}
		if !validPlanID(capability.LeaseID) || !validPlanID(capability.Table) || !validPlanID(capability.Chain) || !validPathDigest(capability.BaseDigest) {
			return nil, nil, CompileDiagnostic{Code: "ownership-conflict", NodeID: scope.node, Field: "capabilities.nodes", Details: "missing ownership or native base digest"}
		}
		drop := blocks[scope]
		sort.Slice(drop, func(i, j int) bool {
			a, b := drop[i], drop[j]
			if a.Interface != b.Interface {
				return a.Interface < b.Interface
			}
			if a.SubjectID != b.SubjectID {
				return a.SubjectID < b.SubjectID
			}
			return compareSourcePrefix(a.Source, b.Source) < 0
		})
		program := domain.LinuxBlockProgram{NodeID: scope.node, NetworkNamespaceID: scope.namespace, NFTVersion: capability.NFTVersion,
			Table: capability.Table, Chain: capability.Chain, LeaseID: capability.LeaseID, ExpectedBaseDigest: capability.BaseDigest, Drop: drop}
		if destinationScope != nil {
			value, err := destinationScope.Canonical()
			if err != nil {
				return nil, nil, err
			}
			program.Scope = &value
		}
		batch, err := RenderLinuxBlockNFT(program)
		if err != nil {
			return nil, nil, err
		}
		plan := LinuxBlockNativePlan{Program: program, NFTBatch: batch}
		step, err := bindLinuxBlockArtifact(plan)
		if err != nil {
			return nil, nil, err
		}
		programs = append(programs, plan)
		steps = append(steps, step)
	}
	return programs, steps, nil
}

func bindLinuxBlockArtifact(plan LinuxBlockNativePlan) (domain.NativePlanStep, error) {
	data, err := json.Marshal(plan)
	if err != nil {
		return domain.NativePlanStep{}, ErrCompile
	}
	artifact := sha256.Sum256(data)
	p := plan.Program
	id := sha256.Sum256([]byte("switchyard/linux-forward-block/v1\x00" + p.NodeID + "\x00" + p.NetworkNamespaceID))
	return domain.NativePlanStep{ID: hex.EncodeToString(id[:]), NodeID: p.NodeID,
		Stage: domain.ProtectIngress, ArtifactDigest: hex.EncodeToString(artifact[:])}, nil
}

func validLinuxInterface(name string) bool {
	return len(name) < 16 && validPlanID(name) && !strings.ContainsAny(name, " /:*\t\n") && name != "." && name != ".."
}

func decodeBlockSnapshot(snapshot domain.Snapshot, schema *intentJSONSchema, target any) error {
	if !validJSONStringUnicode(snapshot.Content) {
		return ErrCompile
	}
	if err := validateSnapshotJSON(snapshot.Content, schema); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(snapshot.Content))
	decoder.DisallowUnknownFields()
	return decoder.Decode(target)
}

func blockInventorySchema() *intentJSONSchema {
	text, boolean := &intentJSONSchema{kind: intentString}, &intentJSONSchema{kind: intentBool}
	ingress := intentObjectSchema(map[string]intentJSONField{
		"tenantId": required(text), "subjectId": required(text), "nodeId": required(text), "namespaceId": required(text),
		"interface": required(text), "sources": required(arrayOf(text)),
	})
	return intentObjectSchema(map[string]intentJSONField{
		"schemaVersion": required(text), "complete": required(boolean), "ingress": required(arrayOf(ingress)),
	})
}

func blockCapabilitiesSchema() *intentJSONSchema {
	text, boolean := &intentJSONSchema{kind: intentString}, &intentJSONSchema{kind: intentBool}
	node := intentObjectSchema(map[string]intentJSONField{
		"nodeId": required(text), "namespaceId": required(text), "platform": required(text), "nftVersion": required(text),
		"inetForward": required(boolean), "ownerTenant": required(text), "leaseId": required(text),
		"table": required(text), "chain": required(text), "baseDigest": required(text),
	})
	return intentObjectSchema(map[string]intentJSONField{"schemaVersion": required(text), "nodes": required(arrayOf(node))})
}

func blockSourcesSchema() *intentJSONSchema {
	text := &intentJSONSchema{kind: intentString}
	return intentObjectSchema(map[string]intentJSONField{
		"schemaVersion": required(text), "tenantId": required(text), "sources": required(arrayOf(text)),
	})
}
