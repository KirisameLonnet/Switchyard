//go:build freebsd

package agent

import "switchyard/internal/domain"

// Only the staged native caller can populate this evidence after checking
// its durable local fence under the same execution lock. A digest on an
// incoming gateway request cannot authorize an authority transition.
func recoveredOPNsenseStageRevision(previous opnsenseJournalRecord, next OPNsenseAssignment) bool {
	if next.stageTakeover == nil || next.StageStepID == "" || next.StagePredecessorNativeDigest == "" {
		return false
	}
	proof := *next.stageTakeover
	source := proof.Measurement.Challenge.Source.Measurement.Challenge.Activation
	old, a, p := source.Receipt.Permit, next.stageRouteAssignment, next.Permit
	if a.VerifyTakeoverPredecessor(source, proof, next.stageRecoverySigner) != nil ||
		source.Receipt.Permit.Target.Stage != domain.ActivateIngress || old.Target.Platform != "opnsense" ||
		old.Target.StepID != previous.StageStepID || a.Fence != next.StageAssignmentFence ||
		p.AuthorityEpoch != a.Epoch || p.AuthorityGeneration != a.AuthorityGeneration ||
		p.TargetRevision != a.Release.Revision || p.ExpectedCurrentRevision != a.ExpectedRevision ||
		p.ReleaseWorkID != a.Release.WorkID || p.PlanHash != a.Release.PlanHash || p.ArtifactDigest != a.Release.ArtifactDigest {
		return false
	}
	r := old.Assignment.Release
	prior := previous.Permit
	return prior.NodeRecoveryScope == old.Target.Scope && prior.OperationID == old.OperationID &&
		prior.AuthorityEpoch == old.Assignment.Epoch && prior.AuthorityGeneration == old.Assignment.AuthorityGeneration &&
		prior.NodeFence == old.AttemptFence && prior.TargetRevision == r.Revision && prior.ReleaseResourceID == r.ResourceID &&
		prior.ReleaseWorkID == r.WorkID && prior.PlanHash == r.PlanHash && prior.ArtifactDigest == r.ArtifactDigest
}
