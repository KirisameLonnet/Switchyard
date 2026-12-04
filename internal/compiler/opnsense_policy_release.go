package compiler

import (
	"encoding/json"
	"reflect"
	"switchyard/internal/domain"
)

func readOPNsensePolicyObservations(tenant string, byKind map[domain.SnapshotKind]domain.Snapshot) (domain.OPNsensePolicyPreparation, error) {
	var c OPNsensePolicyCapabilities
	var inventory compileInventory
	if !decodeCanonicalArtifact(byKind[domain.SnapshotCapabilities].Content, &c) || c.SchemaVersion != OPNsensePolicyCapabilitiesSchema || (c.Preparation.ContinuationProtection != nil || c.Preparation.StagedLocal != nil) || !ValidOPNsensePolicyPreparation(c.Preparation) || c.Preparation.Program.Model.TenantID != tenant ||
		decodeBlockSnapshot(byKind[domain.SnapshotInventory], blockInventorySchema(), &inventory) != nil || !inventory.Complete || inventory.SchemaVersion != InventoryCompileSchema {
		return c.Preparation, ErrCompile
	}
	m := c.Preparation.Program.Model
	if m.RemovalOf != "" {
		if inventory.Ingress == nil || len(inventory.Ingress) != 0 {
			return c.Preparation, ErrCompile
		}
		return c.Preparation, nil
	}
	blocks, err := classifyBlockIngress(tenant, inventory.Ingress)
	if err != nil {
		return c.Preparation, err
	}
	rows := blocks[compileNodeScope{m.NodeID, m.NamespaceID}]
	if len(blocks) != 1 || len(rows) != len(m.Sources) {
		return c.Preparation, ErrCompile
	}
	seen := map[domain.LinuxForwardBlock]bool{}
	for _, r := range rows {
		seen[r] = true
	}
	for _, s := range m.Sources {
		r := domain.LinuxForwardBlock{SubjectID: s.SubjectID, Interface: s.Device, Source: s.Source}
		if !seen[r] {
			return c.Preparation, ErrCompile
		}
		delete(seen, r)
	}
	return c.Preparation, nil
}

func opnsensePolicySteps(p domain.OPNsensePolicyPreparation) ([]domain.NativePlanStep, error) {
	if !ValidOPNsensePolicyPreparation(p) {
		return nil, ErrInvalidPlan
	}
	m := p.Program.Model
	step := func(stage domain.NativeStage, digest string) domain.NativePlanStep {
		return domain.NativePlanStep{ID: policyDigest([]byte("switchyard/pf-policy/v2\x00" + m.NodeID + "\x00" + m.NamespaceID + "\x00" + string(stage))), NodeID: m.NodeID, Stage: stage, ArtifactDigest: digest}
	}
	egress := step(domain.PrepareEgress, p.PathDigest)
	reply := step(domain.PrepareReturn, p.PathDigest)
	guard := step(domain.ProtectIngress, p.GroupBeforeDigest)
	raw, _ := json.Marshal(p)
	activate := step(domain.ActivateIngress, policyDigest(raw))
	activate.Prerequisites = []string{egress.ID, reply.ID, guard.ID}
	return []domain.NativePlanStep{egress, reply, guard, activate}, nil
}

func compileOPNsensePolicyRelease(tenant string, inputs domain.SnapshotManifest, byKind map[domain.SnapshotKind]domain.Snapshot, analysis domain.IntentAnalysis) (OPNsenseRouteCompilation, error) {
	var empty OPNsenseRouteCompilation
	if inputs.CompilerVersion != OPNsensePolicyReleaseCompiler {
		return empty, ErrCompile
	}
	p, err := readOPNsensePolicyObservations(tenant, byKind)
	if err != nil {
		return empty, err
	}
	if p.Program.DNS != nil {
		if err := checkOPNsenseDNSAliasExpiry(p.Program.Model); err != nil {
			return empty, err
		}
	}
	program, err := recompileOPNsensePolicy(analysis, p.Program)
	if err != nil {
		return empty, err
	}
	if !reflect.DeepEqual(program, p.Program) {
		return empty, CompileDiagnostic{Code: "native-preparation-required", Details: "candidate requires a new OPNsense native preflight"}
	}
	steps, err := opnsensePolicySteps(p)
	if err != nil {
		return empty, err
	}
	ir := analysis.Resolved
	encoded, _ := json.Marshal(ir)
	id, err := BindNativePlan(tenant, inputs, encoded, steps)
	if err != nil {
		return empty, err
	}
	plan := OPNsenseNativePlan{NodeID: program.Model.NodeID, NamespaceID: program.Model.NamespaceID, Policy: &p}
	for _, s := range opnsensePolicyPlanSources(p) {
		plan.ManagedIngress = append(plan.ManagedIngress, OPNsenseManagedIngress{SubjectID: s.SubjectID, Device: s.Device, Source: s.Source.Addr()})
	}
	return OPNsenseRouteCompilation{SchemaVersion: OPNsensePolicyReleaseSchema, Inputs: inputs, IR: ir, NativePlans: []OPNsenseNativePlan{plan}, Steps: id.Steps, PlanHash: id.Hash}, nil
}

func verifyOPNsensePolicyRelease(raw []byte, tenant, hash string) (OPNsenseRouteCompilation, string, error) {
	var empty, r OPNsenseRouteCompilation
	if len(raw) > maxPlanIRBytes || !decodeCanonicalArtifact(raw, &r) || r.SchemaVersion != OPNsensePolicyReleaseSchema || r.Inputs.CompilerVersion != OPNsensePolicyReleaseCompiler || r.PlanHash != hash || r.IR.TenantID != tenant || len(r.NativePlans) != 1 {
		return empty, "", ErrInvalidPlan
	}
	p := r.NativePlans[0]
	if !validOPNsensePolicyPlan(p, tenant) {
		return empty, "", ErrInvalidPlan
	}
	analysis := domain.IntentAnalysis{Resolved: r.IR}
	if dns := p.Policy.Program.DNS; dns != nil {
		analysis.DNSConditions = dns.Conditions
	}
	program, err := recompileOPNsensePolicy(analysis, p.Policy.Program)
	if err != nil || !reflect.DeepEqual(program, p.Policy.Program) {
		return empty, "", ErrInvalidPlan
	}
	steps, err := opnsensePolicySteps(*p.Policy)
	if err != nil {
		return empty, "", err
	}
	ir, _ := json.Marshal(r.IR)
	irDigest := policyDigest(ir)
	id, err := bindNativePlanDigest(tenant, r.Inputs, irDigest, steps)
	if err != nil || id.Hash != hash || !sameNativeSteps(id.Steps, r.Steps) {
		return empty, "", ErrInvalidPlan
	}
	return r, irDigest, nil
}

func recompileOPNsensePolicy(analysis domain.IntentAnalysis, prepared domain.OPNsensePolicyProgram) (domain.OPNsensePolicyProgram, error) {
	if prepared.DNS != nil {
		return CompileOPNsenseDNSReleaseProgram(analysis, prepared.Model, prepared.DNS.Groups)
	}
	return CompileOPNsensePolicyProgram(analysis.Resolved.TenantID, analysis.Resolved.Policy, prepared.Model)
}

func validOPNsensePolicyPlan(p OPNsenseNativePlan, tenant string) bool {
	if p.Policy == nil || !ValidOPNsensePolicyPreparation(*p.Policy) || len(p.Routes) != 0 || len(p.PrerequisiteScopes) != 0 {
		return false
	}
	m := p.Policy.Program.Model
	sources := opnsensePolicyPlanSources(*p.Policy)
	if m.TenantID != tenant || m.NodeID != p.NodeID || m.NamespaceID != p.NamespaceID || len(p.ManagedIngress) != len(sources) {
		return false
	}
	for i, s := range sources {
		if p.ManagedIngress[i] != (OPNsenseManagedIngress{SubjectID: s.SubjectID, Device: s.Device, Source: s.Source.Addr()}) {
			return false
		}
	}
	return true
}

func opnsensePolicyPlanSources(p domain.OPNsensePolicyPreparation) []domain.OPNsensePolicySource {
	if p.Removal != nil {
		return p.Removal.Predecessor.Model.Sources
	}
	return p.Program.Model.Sources
}
