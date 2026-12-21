package compiler

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"slices"

	"switchyard/internal/domain"
)

const OpenWrtPolicyCapabilitiesSchema = "switchyard.openwrt-policy-capabilities.v2"
const OpenWrtPolicyReleaseCompiler = "switchyard.openwrt-policy.release.v2"
const OpenWrtPolicyReleaseSchema = "switchyard.openwrt-policy-plan.v2"
const openWrtPolicyNodeSchema = "switchyard.openwrt-policy-node.v2"

type OpenWrtPolicyCapabilities struct {
	SchemaVersion             string                            `json:"schemaVersion"`
	Model                     OpenWrtPolicyModel                `json:"model"`
	Preparation               domain.OpenWrtPolicyPreparation   `json:"preparation"`
	Bootstrap                 *OpenWrtPolicyBootstrap           `json:"bootstrap,omitempty"`
	EnrolledExecutionVerified bool                              `json:"enrolledExecutionVerified,omitempty"`
	DNSResolver               *domain.OpenWrtDNSResolverProfile `json:"dnsResolver,omitempty"`
	// The receipt field is shared by the original neutral handoff and by
	// an active handoff that also keeps the previous local program.
	MeshLocalNeutral *domain.SignedOpenWrtRoutedInstallation `json:"meshLocalNeutral,omitempty"`
	MeshLocalActive  *domain.OpenWrtPolicyCandidate          `json:"meshLocalActive,omitempty"`
	MeshRetirementOf string                                  `json:"meshRetirementOf,omitempty"`
	PFRetirement     *domain.PFScopeRetirementSuccessor      `json:"pfRetirement,omitempty"`
}

type OpenWrtPolicyCompilation struct {
	SchemaVersion string                    `json:"schemaVersion"`
	Inputs        domain.SnapshotManifest   `json:"inputs"`
	IR            domain.ResolvedPolicy     `json:"ir"`
	NativePlan    OpenWrtPolicyCapabilities `json:"nativePlan"`
	Steps         []domain.NativePlanStep   `json:"steps"`
	PlanHash      string                    `json:"planHash"`
}

type OpenWrtPolicyNodeArtifact struct {
	SchemaVersion string                    `json:"schemaVersion"`
	Inputs        domain.SnapshotManifest   `json:"inputs"`
	IRDigest      string                    `json:"irSha256"`
	Plan          OpenWrtPolicyCapabilities `json:"plan"`
	Steps         []domain.NativePlanStep   `json:"steps"`
}

// ValidOpenWrtPolicyPreparation validates frozen data without consulting the
// appliance. The node independently repeats native preparation before mutation.
func ValidOpenWrtPolicyPreparation(p domain.OpenWrtPolicyPreparation) bool {
	c := p.Candidate
	if p.SchemaVersion != "switchyard.openwrt-policy-preparation.v2" || !p.Expected.Valid() || c.NamespaceDevice == 0 || c.NamespaceInode == 0 ||
		ValidateOpenWrtPolicy(c.Program) != nil || !ValidOpenWrtDNSPreparation(p) || len(c.Paths) != len(c.Program.Routing.Routes) ||
		len(p.OriginalDefinitions) == 0 || len(p.OriginalDefinitions) > 1<<20 {
		return false
	}
	for _, d := range []string{p.PriorForwardDigest, p.PriorClassifierDigest, p.ClassifierJumpDigest, p.ClassifierDigest, p.RoutingDigest, p.CandidateDefinitionsDigest, p.CandidateFW4Digest} {
		if !validPathDigest(d) {
			return false
		}
	}
	if policyDigest(p.OriginalDefinitions) != p.Expected.DefinitionsDigest {
		return false
	}
	fragment, err := RenderOpenWrtPolicy(c.Program)
	if err != nil || policyDigest(fragment) != p.CandidateDefinitionsDigest {
		return false
	}
	for i, r := range c.Program.Routing.Routes {
		l := c.Paths[i]
		n := l.Path.Native
		if !validPlanID(l.IngressNetwork) || !validPlanID(l.Path.EgressNetwork) || l.Path.Forward != c.Program.Lease || l.Path.Reply == nil ||
			n.Device != c.NamespaceDevice || n.Inode != c.NamespaceInode || n.Ingress != r.Ingress || n.Egress != r.Egress || n.Mark != r.Mark || n.Mask != r.Mask ||
			n.Table != r.Table || n.LookupPriority != r.LookupPriority || n.TerminalPriority != r.TerminalPriority || n.WireGuard != nil || len(n.Packets) != 1 {
			return false
		}
		packet := n.Packets[0]
		destination, ok := c.Program.Routing.RouteDestinationSample(r)
		sourceOK := !r.SourceLast.IsValid() && packet.Source == r.Source ||
			r.SourceLast.IsValid() && packet.Source.IsValid() && packet.Source.BitLen() == r.Source.BitLen() &&
				r.Source.Compare(packet.Source) <= 0 && packet.Source.Compare(r.LastSource()) <= 0
		if !ok || !sourceOK || packet.Destination != destination || packet.DestinationLast.IsValid() != r.DestinationLast.IsValid() ||
			packet.DestinationLast.IsValid() && packet.DestinationLast.Addr != r.DestinationLast || packet.Gateway != r.Gateway || packet.DeviceRoute != r.DeviceRoute {
			return false
		}
		sections, reply := l.Path.IPv4, l.Path.Reply.IPv4
		if r.Source.Is6() {
			sections, reply = l.Path.IPv6, l.Path.Reply.IPv6
		}
		if sections == nil || (l.Path.IPv4 != nil) != r.Source.Is4() || (l.Path.IPv6 != nil) != r.Source.Is6() ||
			!validPlanID(sections.Lookup) || !validPlanID(sections.Terminal) || !validPlanID(sections.Route) || !reply.IsValid() || reply != reply.Masked() ||
			!reply.Contains(r.Source) || !reply.Contains(r.LastSource()) {
			return false
		}
	}
	return true
}

// capacityDeclared reports whether this capability carries a measured
// resolver capacity. A capability written before capacity was declared keeps
// the compiler ceiling, so an absent declaration is not an error.
func capacityDeclared(capacity domain.OpenWrtDNSCapacity) bool {
	return capacity != (domain.OpenWrtDNSCapacity{})
}

func policyDigest(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }

func validOpenWrtPolicyCapabilities(tenant string, c OpenWrtPolicyCapabilities) bool {
	m, p := c.Model, c.Preparation
	return c.SchemaVersion == OpenWrtPolicyCapabilitiesSchema && m.OwnerTenant == tenant && ValidOpenWrtPolicyPreparation(p) &&
		p.Candidate.Program.Lease == m.Lease && p.Candidate.Program.Routing.NodeID == m.NodeID && p.Candidate.Program.Routing.NamespaceID == m.NamespaceID &&
		p.Candidate.Program.Routing.Forwarding.BaseDigest == m.ForwardingBaseDigest && p.Candidate.Program.Routing.Prerouting.BaseDigest == m.ClassifierBaseDigest &&
		m.ForwardingBaseDigest == p.Expected.ActiveChainDigest && m.ClassifierBaseDigest == p.ClassifierDigest &&
		m.RemovalOf == p.Candidate.Program.RemovalOf && (m.RemovalOf == "" || len(m.Egresses) == 0) &&
		reflect.DeepEqual(m.DNS, p.Candidate.Program.DNS) && (m.DNS == nil || m.DNS.Scope.Node.TenantID == tenant) &&
		validOpenWrtDNSResolverProfile(m, c.DNSResolver) &&
		reflect.DeepEqual(m.Sources, p.Candidate.Program.Routing.ManagedSources) &&
		(!capacityDeclared(m.Capacity) || m.Capacity.Valid()) &&
		(c.Bootstrap == nil || validOpenWrtPolicyBootstrap(c))
}

func readOpenWrtPolicyObservations(tenant string, byKind map[domain.SnapshotKind]domain.Snapshot) (OpenWrtPolicyCapabilities, error) {
	var c OpenWrtPolicyCapabilities
	var inventory compileInventory
	if decodeBlockSnapshot(byKind[domain.SnapshotInventory], blockInventorySchema(), &inventory) != nil || inventory.SchemaVersion != InventoryCompileSchema || !inventory.Complete ||
		!decodeCanonicalArtifact(byKind[domain.SnapshotCapabilities].Content, &c) || !validOpenWrtPolicyCapabilities(tenant, c) ||
		c.MeshLocalNeutral != nil || c.MeshLocalActive != nil || c.MeshRetirementOf != "" || c.PFRetirement != nil {
		return c, ErrCompile
	}
	blocks, err := classifyBlockIngress(tenant, inventory.Ingress)
	if err != nil {
		return c, err
	}
	if c.Model.RemovalOf != "" {
		if previous := c.Preparation.Candidate.PreviousDNS; previous != nil {
			rows := blocks[compileNodeScope{c.Model.NodeID, c.Model.NamespaceID}]
			if len(blocks) != 1 || len(rows) != len(previous.ClientNetworks) ||
				slices.ContainsFunc(rows, func(row domain.LinuxForwardBlock) bool {
					return row.Interface != previous.IngressDevice || !slices.Contains(previous.ClientNetworks, row.Source) ||
						!slices.ContainsFunc(previous.Routes, func(binding domain.LinuxDNSBinding) bool { return binding.SubjectID == row.SubjectID })
				}) {
				return c, ErrCompile
			}
			return c, nil
		}
		if len(inventory.Ingress) != 0 || len(blocks) != 0 {
			return c, ErrCompile
		}
		return c, nil
	}
	rows := blocks[compileNodeScope{c.Model.NodeID, c.Model.NamespaceID}]
	if len(blocks) != 1 || len(rows) != len(c.Model.Sources) {
		return c, ErrCompile
	}
	seen := map[domain.LinuxForwardBlock]bool{}
	for _, r := range rows {
		seen[r] = true
	}
	for _, r := range c.Model.Sources {
		if !seen[r] {
			return c, ErrCompile
		}
		delete(seen, r)
	}
	return c, nil
}

func openWrtPolicySteps(c OpenWrtPolicyCapabilities) ([]domain.NativePlanStep, error) {
	raw, err := json.Marshal(c)
	if err != nil {
		return nil, ErrInvalidPlan
	}
	step := func(stage domain.NativeStage, digest string) domain.NativePlanStep {
		return domain.NativePlanStep{ID: policyDigest([]byte("switchyard/openwrt-policy/v2\x00" + c.Model.NodeID + "\x00" + c.Model.NamespaceID + "\x00" + string(stage))), NodeID: c.Model.NodeID, Stage: stage, ArtifactDigest: digest}
	}
	// RoutingDigest covers the coherent forward AND return kernel/declaration
	// proof; both stages deliberately bind that same complete witness.
	egress := step(domain.PrepareEgress, c.Preparation.RoutingDigest)
	reply := step(domain.PrepareReturn, c.Preparation.RoutingDigest)
	guard := step(domain.ProtectIngress, c.Preparation.Expected.DefinitionsDigest)
	activate := step(domain.ActivateIngress, policyDigest(raw))
	activate.Prerequisites = []string{egress.ID, reply.ID, guard.ID}
	return []domain.NativePlanStep{egress, reply, guard, activate}, nil
}

func compileOpenWrtPolicyRelease(tenant string, inputs domain.SnapshotManifest, byKind map[domain.SnapshotKind]domain.Snapshot, ir domain.ResolvedPolicy) (OpenWrtPolicyCompilation, error) {
	var empty OpenWrtPolicyCompilation
	if inputs.CompilerVersion != OpenWrtPolicyReleaseCompiler {
		return empty, ErrCompile
	}
	c, err := readOpenWrtPolicyObservations(tenant, byKind)
	if err != nil {
		return empty, err
	}
	if c.Bootstrap != nil {
		return empty, CompileDiagnostic{Code: "native-preparation-required", Details: "the template is not a release preparation"}
	}
	program, err := CompileOpenWrtPolicyProgram(tenant, ir.Policy, c.Model)
	if err != nil {
		return empty, err
	}
	if !reflect.DeepEqual(program, c.Preparation.Candidate.Program) {
		return empty, CompileDiagnostic{Code: "native-preparation-required", Details: "candidate requires a new OpenWrt native preflight"}
	}
	steps, err := openWrtPolicySteps(c)
	if err != nil {
		return empty, err
	}
	encoded, err := json.Marshal(ir)
	if err != nil {
		return empty, err
	}
	id, err := BindNativePlan(tenant, inputs, encoded, steps)
	if err != nil {
		return empty, err
	}
	return OpenWrtPolicyCompilation{OpenWrtPolicyReleaseSchema, inputs, ir, c, id.Steps, id.Hash}, nil
}

func VerifyOpenWrtPolicyRelease(raw []byte, tenant, hash string) (OpenWrtPolicyCompilation, error) {
	var empty, r OpenWrtPolicyCompilation
	if len(raw) > maxPlanIRBytes || !decodeCanonicalArtifact(raw, &r) || r.SchemaVersion != OpenWrtPolicyReleaseSchema || r.Inputs.CompilerVersion != OpenWrtPolicyReleaseCompiler ||
		r.PlanHash != hash || r.IR.TenantID != tenant || r.NativePlan.Bootstrap != nil || !validOpenWrtPolicyCapabilities(tenant, r.NativePlan) {
		return empty, ErrInvalidPlan
	}
	program, err := CompileOpenWrtPolicyProgram(tenant, r.IR.Policy, r.NativePlan.Model)
	if err != nil || !reflect.DeepEqual(program, r.NativePlan.Preparation.Candidate.Program) {
		return empty, ErrInvalidPlan
	}
	steps, err := openWrtPolicySteps(r.NativePlan)
	if err != nil {
		return empty, err
	}
	encoded, _ := json.Marshal(r.IR)
	id, err := BindNativePlan(tenant, r.Inputs, encoded, steps)
	if err != nil || id.Hash != hash || !sameNativeSteps(id.Steps, r.Steps) {
		return empty, ErrInvalidPlan
	}
	return r, nil
}

func ProjectOpenWrtPolicyArtifact(raw []byte, scope domain.NodeRecoveryScope, hash string) (OpenWrtPolicyNodeArtifact, error) {
	var empty OpenWrtPolicyNodeArtifact
	r, err := VerifyOpenWrtPolicyRelease(raw, scope.TenantID, hash)
	if err != nil || r.NativePlan.Model.NodeID != scope.NodeID || r.NativePlan.Model.NamespaceID != scope.NamespaceID {
		return empty, ErrInvalidPlan
	}
	ir, _ := json.Marshal(r.IR)
	return OpenWrtPolicyNodeArtifact{openWrtPolicyNodeSchema, r.Inputs, policyDigest(ir), r.NativePlan, r.Steps}, nil
}

func VerifyScopedOpenWrtPolicyArtifact(raw []byte, scope domain.NodeRecoveryScope, hash string) (OpenWrtPolicyNodeArtifact, error) {
	var empty, a OpenWrtPolicyNodeArtifact
	if len(raw) > maxPlanIRBytes || !decodeCanonicalArtifact(raw, &a) || a.SchemaVersion != openWrtPolicyNodeSchema || a.Inputs.CompilerVersion != OpenWrtPolicyReleaseCompiler ||
		a.Plan.Bootstrap != nil || !validOpenWrtPolicyCapabilities(scope.TenantID, a.Plan) ||
		a.Plan.Model.NodeID != scope.NodeID || a.Plan.Model.NamespaceID != scope.NamespaceID {
		return empty, ErrInvalidPlan
	}
	steps, err := openWrtPolicySteps(a.Plan)
	if err != nil {
		return empty, err
	}
	id, err := bindNativePlanDigest(scope.TenantID, a.Inputs, a.IRDigest, steps)
	if err != nil || id.Hash != hash || !sameNativeSteps(id.Steps, a.Steps) {
		return empty, ErrInvalidPlan
	}
	return a, nil
}
