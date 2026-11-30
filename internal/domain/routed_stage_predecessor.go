package domain

// VerifyPredecessor binds a replacement assignment to the exact signed local
// activation it must preserve or replace. The original receipt can outlive
// its installation permit. It proves history; the executor must separately
// recheck that checkpoint and its native ownership before making any change.
func (a RouteStageAssignment) VerifyPredecessor(previous SignedRouteStageReceipt, signer NodeRecoverySigner) error {
	p := previous.Receipt.Permit
	old := p.Assignment
	digest, err := previous.Digest()
	if !a.Valid() || a.PredecessorDigest == "" || err != nil || digest != a.PredecessorDigest ||
		previous.Verify(p, signer) != nil || p.Target.Stage != ActivateIngress ||
		a.Scope != old.Scope || a.Platform != old.Platform || a.AuthorityID != old.AuthorityID ||
		a.Epoch != old.Epoch || a.AuthorityGeneration != old.AuthorityGeneration ||
		a.Release.ResourceID != old.Release.ResourceID || a.Fence <= old.Fence ||
		a.ExpectedRevision != old.Release.Revision || a.Release.Revision <= old.Release.Revision {
		return ErrRouteStagePermit
	}
	return nil
}
