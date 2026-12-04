package domain

import (
	"strings"
	"time"
)

const PFRouteContinuationVersion = 1

type PFContinuationReason string

const (
	ErrPFContinuationCapability PFContinuationReason = "pf-continuation-capability-required"
	ErrPFRetainedMeshChanged    PFContinuationReason = "pf-continuation-retained-mesh-changed"
	ErrPFContinuationInactive   PFContinuationReason = "pf-continuation-predecessor-inactive"
	ErrPFRetainedPeerNotReady   PFContinuationReason = "pf-continuation-retained-peer-not-ready"
	ErrPFPeerRefreshTimeout     PFContinuationReason = "pf-continuation-peer-refresh-timeout"
)

func (r PFContinuationReason) Error() string { return string(r) }

// PFRouteContinuation binds a PF-only deployment to its separate local
// publication. The enclosing Release is the immutable shared publication.
type PFRouteContinuation struct {
	InputGeneration    uint64            `json:"inputGeneration"`
	PlanHash           string            `json:"planHash"`
	LocalRelease       RouteStageRelease `json:"localRelease"`
	RetainedMeshDigest string            `json:"retainedMeshSha256"`
}

func (a RouteStageAssignment) validPFContinuation() bool {
	c := a.PFContinuation
	local := c.LocalRelease
	work, workID := strings.CutPrefix(local.WorkID, "work-")
	return a.Platform == "opnsense" && a.Scope.NamespaceID == "root" &&
		a.Fence > 1 && a.TakeoverDigest == "" && proofDigest(a.PredecessorDigest) &&
		a.ExpectedRevision == a.Release.Revision && c.InputGeneration > a.Release.InputGeneration &&
		proofDigest(c.PlanHash) && c.PlanHash != a.Release.PlanHash && proofDigest(c.RetainedMeshDigest) &&
		local.ResourceID != "" && local.ResourceID == EnrolledPolicyTargetResourceID(a.Scope) && local.ResourceID != a.Release.ResourceID &&
		local.WorkID != a.Release.WorkID && workID && proofDigest(work) &&
		local.Revision > 0 && local.InputGeneration > 0 && proofDigest(local.PlanHash) && proofDigest(local.ArtifactDigest)
}

func (a RouteStageAssignment) DeploymentInputGeneration() uint64 {
	if c := a.PFContinuation; c != (PFRouteContinuation{}) {
		return c.InputGeneration
	}
	return a.Release.InputGeneration
}

// CheckPFContinuationCapability requires a recent signed declaration from the
// PF agent in the active authority generation.
func CheckPFContinuationCapability(signed SignedInventoryObservation, signer NodeRecoverySigner,
	authority, epoch string, generation uint64, now time.Time,
) error {
	o := signed.Observation
	if o.Snapshot.PFContinuationVersion != PFRouteContinuationVersion || o.Source.Kind != InventoryOPNsenseConfigd ||
		o.AuthorityEpoch != epoch || o.AuthorityGeneration != generation || !o.FreshAt(now) ||
		signed.Verify(authority, signer) != nil {
		return ErrPFContinuationCapability
	}
	return nil
}

// StagedPFLocalProof carries a successful staged activation. Its signed
// assignment binds both publications and the exact composed native projection.
type StagedPFLocalProof struct {
	Activation SignedRouteStageReceipt `json:"stagedActivation"`
}

func (s StagedPFLocalProof) Verify(assignment RouteStageAssignment, signer NodeRecoverySigner) error {
	p := s.Activation.Receipt.Permit
	if p.Assignment != assignment || assignment.PFContinuation == (PFRouteContinuation{}) ||
		p.Target.Stage != ActivateIngress || s.Activation.Verify(p, signer) != nil {
		return ErrPFContinuationInactive
	}
	return nil
}
