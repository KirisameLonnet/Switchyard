package domain

// OPNsenseMeshPreparation binds a read-only native recheck to the exact
// activated program and its durable proof. PolicyRevision is the published
// revision, which can be ahead of this node's last confirmed activation.
type OPNsenseMeshPreparation struct {
	PolicyResourceID string                    `json:"policyResourceId"`
	PolicyRevision   uint64                    `json:"policyRevision"`
	Predecessor      SignedRouteStageReceipt   `json:"predecessor"`
	Prior            OPNsensePolicyPreparation `json:"prior"`
}

func (p OPNsenseMeshPreparation) ValidFor(scope NodeRecoveryScope) bool {
	active := p.Predecessor.Receipt.Permit
	model := p.Prior.Program.Model
	return p.PolicyRevision != 0 && inventoryID(p.PolicyResourceID) &&
		active.Valid() && active.Target.Scope == scope && active.Target.Platform == "opnsense" &&
		active.Target.Stage == ActivateIngress && active.Assignment.Release.ResourceID == p.PolicyResourceID &&
		active.Assignment.Release.Revision <= p.PolicyRevision &&
		model.TenantID == scope.TenantID && model.NodeID == scope.NodeID && model.NamespaceID == scope.NamespaceID &&
		p.Prior.Removal == nil && p.Prior.DNS == nil && p.Prior.Program.DNS == nil
}
