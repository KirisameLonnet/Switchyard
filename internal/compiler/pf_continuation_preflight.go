package compiler

import (
	"reflect"
	"slices"
	"time"

	"switchyard/internal/domain"
)

// PFContinuationPreflight is part of the job digested by the node's signed
// preparation result. PriorArtifact must be the bytes bound by Predecessor.
type PFContinuationPreflight struct {
	Predecessor   domain.SignedRouteStageReceipt `json:"predecessor"`
	PriorArtifact []byte                         `json:"priorArtifact"`
}

// PFContinuationDraft reconstructs the installed mesh and replaces only the
// local program. The agent separately verifies its signed native checkpoint.
func PFContinuationDraft(scope domain.NodeRecoveryScope, basis PFContinuationPreflight, local *domain.OPNsensePolicyProgram,
) (domain.OPNsensePolicyPreparation, domain.OPNsensePolicyPreparation, error) {
	var empty domain.OPNsensePolicyPreparation
	permit := basis.Predecessor.Receipt.Permit
	at, err := time.Parse(time.RFC3339Nano, basis.Predecessor.Receipt.ObservedAt)
	if err != nil || permit.Target.Scope != scope || permit.Target.Stage != domain.ActivateIngress ||
		permit.Target.Platform != string(RoutePlatformOPNsense) {
		return empty, empty, domain.ErrPFContinuationInactive
	}
	artifact, _, err := VerifyAssignedStagedRoutePermit(basis.PriorArtifact, permit, at)
	if err != nil || artifact.OPNsense == nil || artifact.OPNsense.Native.Policy == nil {
		return empty, empty, domain.ErrPFContinuationInactive
	}
	prior := *artifact.OPNsense.Native.Policy
	var previousLocal *domain.OPNsensePolicyProgram
	mesh := prior.Program
	if previous := prior.ContinuationProtection; previous != nil {
		previousLocal, mesh = previous.NextLocal, previous.Mesh
	} else if prior.MeshLocal != nil {
		previousLocal = &prior.MeshLocal.Program
		mesh = pfProgramWithoutLocal(prior.Program, *previousLocal)
	}
	if expected, err := ComposePFLocalProgram(mesh, previousLocal); err != nil || !reflect.DeepEqual(expected, prior.Program) {
		return empty, empty, domain.ErrPFRetainedMeshChanged
	}
	combined, err := ComposePFLocalProgram(mesh, local)
	if err != nil {
		return empty, empty, err
	}
	protection, err := BindPFContinuationProtection(mesh, previousLocal, local)
	if err != nil {
		return empty, empty, err
	}
	draft := domain.OPNsensePolicyPreparation{Program: combined, ContinuationProtection: protection}
	if prior.Program.DNS != nil {
		draft.DNS = &domain.OPNsenseDNSChange{Previous: prior.Program.DNS}
	}
	return prior, draft, nil
}

// PFContinuationProjectionFor uses only the signed native preparation and the
// immutable public release to construct the scheduled PF projection.
func PFContinuationProjectionFor(public []byte, assignment domain.RouteStageAssignment, basis PFContinuationPreflight,
	local *domain.OPNsensePolicyProgram, prepared domain.OPNsensePolicyPreparation,
) (PFContinuationProjection, error) {
	var empty PFContinuationProjection
	prior, draft, err := PFContinuationDraft(assignment.Scope, basis, local)
	if err != nil {
		return empty, err
	}
	if !ValidOPNsensePolicyPreparation(prepared) || !reflect.DeepEqual(draft.Program, prepared.Program) ||
		!reflect.DeepEqual(draft.ContinuationProtection, prepared.ContinuationProtection) ||
		prepared.GroupBeforeDigest != prior.CandidateGroupDigest || prepared.ExternalModelDigest != prior.ExternalModelDigest ||
		prepared.NativeUnmanagedDigest != prior.NativeUnmanagedDigest ||
		(draft.DNS == nil) != (prepared.DNS == nil) ||
		prepared.DNS != nil && !reflect.DeepEqual(prepared.DNS.Previous, prior.Program.DNS) {
		return empty, domain.ErrPFRetainedMeshChanged
	}
	release, err := verifyPFContinuationPublicRelease(public, assignment)
	if err != nil {
		return empty, err
	}
	scope := RouteScope{NodeID: assignment.Scope.NodeID, NamespaceID: assignment.Scope.NamespaceID}
	i := slices.IndexFunc(release.OPNsense, func(plan OPNsenseStagedPlan) bool { return plan.Native.scope() == scope })
	if i < 0 {
		return empty, domain.ErrPFRetainedMeshChanged
	}
	plan := release.OPNsense[i]
	plan.Native.Policy = &prepared
	plan.PreparedPaths = slices.Clone(plan.PreparedPaths)
	digest := prepared.Digest()
	for i := range plan.PreparedPaths {
		plan.PreparedPaths[i].PreparationDigest = digest
	}
	if !sameRetainedPFMesh(release.OPNsense[i], plan, local) {
		return empty, domain.ErrPFRetainedMeshChanged
	}
	return PFContinuationProjection{SchemaVersion: PFContinuationProjectionVersion,
		Paths: release.IR.Mesh, PublicSteps: release.Steps, Plan: plan, LocalProgram: local}, nil
}

func DecodePFContinuationNativePreparation(raw []byte) (domain.OPNsensePolicyPreparation, error) {
	var c OPNsensePolicyCapabilities
	if !decodeCanonicalArtifact(raw, &c) || c.SchemaVersion != OPNsensePolicyCapabilitiesSchema ||
		!c.EnrolledExecutionVerified || c.Preparation.ContinuationProtection == nil || !ValidOPNsensePolicyPreparation(c.Preparation) {
		return domain.OPNsensePolicyPreparation{}, domain.ErrPolicyPreparation
	}
	return c.Preparation, nil
}

// VerifyPFContinuationPublicProjection binds a scoped projection to the
// immutable mesh slice when re-observing a previously activated peer.
func VerifyPFContinuationPublicProjection(public, raw []byte, a domain.RouteStageAssignment) error {
	p, err := verifyScopedPFStageProjection(raw, a)
	if err != nil {
		return err
	}
	release, err := verifyPFContinuationPublicRelease(public, a)
	if err != nil {
		return err
	}
	return verifyPFContinuationProjection(release, p, a, raw)
}
