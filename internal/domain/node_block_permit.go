package domain

// InitialBlockPermit authorizes the first block plan for one node namespace.
// Acceptance requires an independently verified active authority head and the
// exact durable permit read from that head's intent cluster.
type InitialBlockPermit struct {
	TenantID          string `json:"tenantId"`
	NodeID            string `json:"nodeId"`
	NamespaceID       string `json:"namespaceId"`
	LeaseID           string `json:"leaseId"`
	OperationID       string `json:"operationId"`
	Epoch             string `json:"authorityEpoch"`
	PlanHash          string `json:"planHash"`
	ExpiresAt         string `json:"expiresAt"` // Canonical UTC RFC 3339 seconds.
	ReleaseResourceID string `json:"releaseResourceId,omitempty"`
	ReleaseWorkID     string `json:"releaseWorkId,omitempty"`
	TargetRevision    uint64 `json:"targetRevision,omitempty"`
	ArtifactDigest    string `json:"artifactDigest,omitempty"`
}

// InitialBlockAssignment includes the artifact when the permit references
// a release. The bytes have been scoped by the live intent authority.
type InitialBlockAssignment struct {
	Permit   InitialBlockPermit
	Artifact []byte
}

// SealedBlockAssignment binds a historical permit to a checkpoint held by
// the independent recovery authority.
type SealedBlockAssignment struct {
	Permit           InitialBlockPermit
	CheckpointDigest string
	Artifact         []byte
}
