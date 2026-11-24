package compiler

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"

	"switchyard/internal/domain"
)

// LinuxHostNodeArtifact contains one node's program and the digests needed
// to reconstruct the complete PlanHash without delivering other programs.
type LinuxHostNodeArtifact struct {
	Inputs   domain.SnapshotManifest `json:"inputs"`
	IRDigest string                  `json:"irSha256"`
	Steps    []domain.NativePlanStep `json:"steps"`
	Plan     LinuxHostNativePlan     `json:"plan"`
}

// VerifyLinuxHostArtifact reconstructs the complete publication and selects
// one namespace. The caller supplies the independently authorized hash.
func VerifyLinuxHostArtifact(raw []byte, tenant, node, namespace, authorizedHash string) (LinuxHostNodeArtifact, error) {
	var candidate LinuxHostCompilation
	var empty LinuxHostNodeArtifact
	if len(raw) > maxPlanIRBytes || !validPlanID(node) || !validPlanID(namespace) || !validPathDigest(authorizedHash) ||
		!decodeCanonicalArtifact(raw, &candidate) || candidate.SchemaVersion != LinuxHostPlanSchema || candidate.PlanHash != authorizedHash ||
		candidate.IR.TenantID != tenant || len(candidate.NativePlans) == 0 || len(candidate.NativePlans) > maxPlanSteps/4 ||
		candidate.IR.Policy.Default == nil {
		return empty, ErrInvalidPlan
	}
	sourceCount := 0
	for _, row := range candidate.NativePlans {
		sourceCount += len(row.Program.ManagedSources)
	}
	policy, err := loadHostRoutePolicy(candidate.IR.Policy, sourceCount)
	if err != nil {
		return empty, ErrInvalidPlan
	}
	steps := make([]domain.NativePlanStep, 0, len(candidate.NativePlans)*4)
	var selected LinuxHostNativePlan
	for _, row := range candidate.NativePlans {
		p := row.Program
		scoped, err := checkedHostNodeProgram(row, tenant)
		if err != nil {
			return empty, err
		}
		flows, err := policy.flows(p.ManagedSources)
		if err != nil || len(flows) != len(p.Routes) {
			return empty, ErrInvalidPlan
		}
		for i, flow := range flows {
			route := p.Routes[i]
			if route.SubjectID != flow.subject || route.RuleID != flow.rule || route.EgressID != flow.egress ||
				route.Ingress != flow.ingress || route.Source != flow.source || route.Destination != flow.destination {
				return empty, ErrInvalidPlan
			}
		}
		steps = append(steps, scoped...)
		if p.NodeID == node && p.NamespaceID == namespace {
			selected = row
		}
	}
	ir, err := json.Marshal(candidate.IR)
	if err != nil || selected.Program.NodeID == "" {
		return empty, ErrInvalidPlan
	}
	digest := sha256.Sum256(ir)
	irDigest := hex.EncodeToString(digest[:])
	identity, err := bindNativePlanDigest(tenant, candidate.Inputs, irDigest, steps)
	if err != nil || identity.Hash != authorizedHash || !sameNativeSteps(identity.Steps, candidate.Steps) {
		return empty, ErrInvalidPlan
	}
	return LinuxHostNodeArtifact{Inputs: candidate.Inputs, IRDigest: irDigest, Steps: identity.Steps, Plan: selected}, nil
}

func VerifyLinuxHostNodeArtifact(candidate LinuxHostNodeArtifact, tenant, node, namespace, authorizedHash string) error {
	p := candidate.Plan.Program
	if p.NodeID != node || p.NamespaceID != namespace || !validPathDigest(authorizedHash) {
		return ErrInvalidPlan
	}
	identity, err := bindNativePlanDigest(tenant, candidate.Inputs, candidate.IRDigest, candidate.Steps)
	if err != nil || identity.Hash != authorizedHash || !sameNativeSteps(identity.Steps, candidate.Steps) {
		return ErrInvalidPlan
	}
	steps, err := checkedHostNodeProgram(candidate.Plan, tenant)
	if err != nil {
		return err
	}
	scoped, err := orderNativeSteps(steps)
	if err != nil {
		return err
	}
	for _, step := range scoped {
		index := slices.IndexFunc(identity.Steps, func(full domain.NativePlanStep) bool { return full.ID == step.ID })
		if index < 0 || !sameNativeStep(identity.Steps[index], step) {
			return ErrInvalidPlan
		}
	}
	return nil
}

func checkedHostNodeProgram(row LinuxHostNativePlan, tenant string) ([]domain.NativePlanStep, error) {
	p := row.Program
	if !validPlanID(p.NodeID) || !validPlanID(p.NamespaceID) || !validPlanID(p.NFTVersion) || len(row.Paths) != len(p.Routes) {
		return nil, ErrInvalidPlan
	}
	forwarding, prerouting, err := RenderLinuxHostRouteNFT(p)
	if err != nil || !bytes.Equal(forwarding, row.ForwardingNFT) || !bytes.Equal(prerouting, row.PreroutingNFT) {
		return nil, ErrInvalidPlan
	}
	for i, path := range row.Paths {
		family := domain.PathIPv4
		if p.Routes[i].Source.Is6() {
			family = domain.PathIPv6
		}
		if path.TenantID != tenant || path.Family != family || path.Forward.Status != domain.PathTraceArrived ||
			path.Return.Status != domain.PathTraceArrived || len(path.Forward.Selections) == 0 || len(path.Return.Selections) == 0 {
			return nil, ErrInvalidPlan
		}
	}
	return bindHostPlan(row)
}
