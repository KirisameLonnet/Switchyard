package domain

import "reflect"

// RoutedPlanLeases names the native resources authorized for this namespace.
type RoutedPlanLeases struct {
	Prerouting string   `json:"prerouting"`
	Forwarding string   `json:"forwarding"`
	Egresses   []string `json:"egresses"`
}

type RoutedPlanPermit struct {
	TenantID                string           `json:"tenantId"`
	NodeID                  string           `json:"nodeId"`
	NamespaceID             string           `json:"namespaceId"`
	OperationID             string           `json:"operationId"`
	ScopedOperation         bool             `json:"scopedOperation,omitempty"`
	AuthorityEpoch          string           `json:"authorityEpoch"`
	AuthorityGeneration     uint64           `json:"authorityGeneration"`
	NodeFence               uint64           `json:"nodeFence"`
	ReleaseResourceID       string           `json:"releaseResourceId"`
	ReleaseWorkID           string           `json:"releaseWorkId"`
	TargetRevision          uint64           `json:"targetRevision"`
	ExpectedCurrentRevision uint64           `json:"expectedCurrentRevision"`
	InputGeneration         uint64           `json:"inputGeneration"`
	PlanHash                string           `json:"planHash"`
	ArtifactDigest          string           `json:"artifactDigest"`
	ExpiresAt               string           `json:"expiresAt"`
	Leases                  RoutedPlanLeases `json:"leases"`
}

// MatchesRenewal keeps the immutable target and expected baseline fixed.
// Only the operation identifier, location, fence and expiry may advance.
func (p RoutedPlanPermit) MatchesRenewal(next RoutedPlanPermit) bool {
	if next.NodeFence < p.NodeFence {
		return false
	}
	if next.NodeFence > p.NodeFence {
		p.NodeFence, p.OperationID, p.ScopedOperation, p.ExpiresAt = next.NodeFence, next.OperationID, next.ScopedOperation, next.ExpiresAt
	}
	return reflect.DeepEqual(p, next)
}
