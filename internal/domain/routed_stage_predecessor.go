package domain

// VerifyPredecessor binds a replacement assignment to the exact signed local
// activation it must preserve or replace. The original receipt can outlive
// its installation permit. It proves history; the executor must separately
// recheck that checkpoint and its native ownership before making any change.
func (a RouteStageAssignment) VerifyPredecessor(previous SignedRouteStageReceipt, signer NodeRecoverySigner) error {
	if a.TakeoverDigest != "" || a.Epoch != previous.Receipt.Permit.Assignment.Epoch ||
		a.AuthorityGeneration != previous.Receipt.Permit.Assignment.AuthorityGeneration {
		return ErrRouteStagePermit
	}
	return a.verifyPredecessorIdentity(previous, signer, false)
}

// VerifyAuthorityHandoverPredecessor admits the first publication of a different
// trusted authority over an installed predecessor. Epoch and generation belong
// to each authority's own chain, so they are not compared; everything else
// about the predecessor (signature, scope, release lineage, revision order,
// fence order) is verified exactly as for a continuation. The caller must have
// established that the new authority is trusted, active and newer than its own
// recorded position.
func (a RouteStageAssignment) VerifyAuthorityHandoverPredecessor(previous SignedRouteStageReceipt, signer NodeRecoverySigner) error {
	if a.TakeoverDigest != "" || a.AuthorityID == previous.Receipt.Permit.Assignment.AuthorityID {
		return ErrRouteStagePermit
	}
	return a.verifyPredecessorIdentity(previous, signer, true)
}

func (a RouteStageAssignment) verifyPredecessorIdentity(previous SignedRouteStageReceipt, signer NodeRecoverySigner, handover bool) error {
	p := previous.Receipt.Permit
	old := p.Assignment
	digest, err := previous.Digest()
	if !a.Valid() || a.PredecessorDigest == "" || err != nil || digest != a.PredecessorDigest ||
		previous.Verify(p, signer) != nil || p.Target.Stage != ActivateIngress ||
		a.Scope != old.Scope || a.Platform != old.Platform || !handover && a.AuthorityID != old.AuthorityID ||
		a.Release.ResourceID != old.Release.ResourceID || a.Fence <= old.Fence ||
		a.ExpectedRevision != old.Release.Revision {
		return ErrRouteStagePermit
	}
	if a.PFContinuation != (PFRouteContinuation{}) {
		if a.Release != old.Release || a.PFContinuation.InputGeneration <= old.DeploymentInputGeneration() {
			return ErrRouteStagePermit
		}
		if old.PFContinuation != (PFRouteContinuation{}) &&
			(a.PFContinuation.LocalRelease.Revision <= old.PFContinuation.LocalRelease.Revision ||
				a.PFContinuation.RetainedMeshDigest != old.PFContinuation.RetainedMeshDigest) {
			return ErrRouteStagePermit
		}
		return nil
	}
	if a.Release.Revision <= old.Release.Revision {
		return ErrRouteStagePermit
	}
	return nil
}

// VerifyTakeoverPredecessor admits the first forward publication after one
// signed handoff. The caller must also bind that proof to its active authority
// head (controller) or durable local authority fence (native executor).
func (a RouteStageAssignment) VerifyTakeoverPredecessor(previous SignedRouteStageReceipt, takeover SignedRouteTakeover, signer NodeRecoverySigner) error {
	c := takeover.Measurement.Challenge
	digest, err := takeover.Digest()
	sourceDigest, sourceErr := c.Source.Measurement.Challenge.Activation.Digest()
	previousDigest, previousErr := previous.Digest()
	if a.TakeoverDigest == "" || err != nil || a.TakeoverDigest != digest || takeover.Verify(c, signer) != nil ||
		a.AuthorityID != c.AuthorityID || a.Epoch != c.NextEpoch || a.AuthorityGeneration != c.NextGeneration ||
		sourceErr != nil || previousErr != nil || sourceDigest != previousDigest {
		return ErrRouteStagePermit
	}
	return a.verifyPredecessorIdentity(previous, signer, false)
}
