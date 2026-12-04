package compiler

import (
	"crypto/sha256"
	"encoding/hex"
	"time"

	"switchyard/internal/domain"
)

// VerifyStagedRoutePermit pairs a scoped native program with the exact stage
// and direct prerequisites in an independently obtained authority permit.
// The authority still has to verify the permit and the current readiness of
// the pinned evidence chain.
func VerifyStagedRoutePermit(raw []byte, permit domain.RouteStagePermit, now time.Time) (StagedRouteNodeArtifact, StagedRouteOperation, error) {
	var empty StagedRouteNodeArtifact
	var missing StagedRouteOperation
	if len(raw) == 0 || len(raw) > maxPlanIRBytes || !permit.ValidAt(now) {
		return empty, missing, domain.ErrRouteStagePermit
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != permit.Assignment.ProjectedArtifactDigest {
		return empty, missing, domain.ErrRouteStagePermit
	}
	target := permit.Target
	scope := StagedRouteScope{
		RouteScope: RouteScope{NodeID: target.Scope.NodeID, NamespaceID: target.Scope.NamespaceID},
		Platform:   RoutePlatform(target.Platform),
	}
	artifact, operation, err := VerifyStagedRouteNodeArtifact(raw, target.Scope.TenantID, scope, target.Stage, permit.Assignment.Release.PlanHash)
	if err != nil || operation.Local.Identity(target.Scope.TenantID) != target || len(operation.Prerequisites) != len(permit.Prerequisites) {
		return empty, missing, domain.ErrRouteStagePermit
	}
	for i, observed := range operation.Prerequisites {
		if observed.Identity(target.Scope.TenantID) != permit.Prerequisites[i].Identity {
			return empty, missing, domain.ErrRouteStagePermit
		}
	}
	return artifact, operation, nil
}

func (s StagedRouteStep) Identity(tenant string) domain.RouteStageIdentity {
	return domain.RouteStageIdentity{
		Scope:    domain.NodeRecoveryScope{TenantID: tenant, NodeID: s.Scope.NodeID, NamespaceID: s.Scope.NamespaceID},
		Platform: string(s.Scope.Platform), StepID: s.Step.ID, Stage: s.Step.Stage, ProgramDigest: s.Step.ArtifactDigest,
	}
}

// VerifyAssignedStagedRouteOperation dispatches only the explicitly scoped
// PF assignment to the continuation format. Legacy plans retain their
// existing decoder and graph validation.
func VerifyAssignedStagedRouteOperation(raw []byte, assignment domain.RouteStageAssignment, stage domain.NativeStage,
) (StagedRouteNodeArtifact, StagedRouteOperation, error) {
	if assignment.PFContinuation == (domain.PFRouteContinuation{}) {
		scope := StagedRouteScope{RouteScope: RouteScope{NodeID: assignment.Scope.NodeID, NamespaceID: assignment.Scope.NamespaceID},
			Platform: RoutePlatform(assignment.Platform)}
		return VerifyStagedRouteNodeArtifact(raw, assignment.Scope.TenantID, scope, stage, assignment.Release.PlanHash)
	}
	p, err := verifyScopedPFStageProjection(raw, assignment)
	if err != nil {
		return StagedRouteNodeArtifact{}, StagedRouteOperation{}, err
	}
	op, err := PFContinuationOperation(p, stage)
	return scopedPFNativeArtifact(p), op, err
}

// VerifyAssignedStagedRoutePermit binds the artifact and exact local
// prerequisites to the authority's permit before native execution.
func VerifyAssignedStagedRoutePermit(raw []byte, permit domain.RouteStagePermit, now time.Time,
) (StagedRouteNodeArtifact, StagedRouteOperation, error) {
	if permit.Assignment.PFContinuation == (domain.PFRouteContinuation{}) {
		return VerifyStagedRoutePermit(raw, permit, now)
	}
	p, op, err := VerifyPFContinuationStage(raw, permit, now)
	if err != nil {
		return StagedRouteNodeArtifact{}, StagedRouteOperation{}, err
	}
	return scopedPFNativeArtifact(p), op, nil
}

func scopedPFNativeArtifact(p PFContinuationProjection) StagedRouteNodeArtifact {
	return StagedRouteNodeArtifact{SchemaVersion: PFContinuationProjectionVersion,
		Inputs: domain.SnapshotManifest{CompilerVersion: MixedRouteReleaseCompilerV3}, OPNsense: &p.Plan}
}
