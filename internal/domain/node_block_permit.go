package domain

const InitialBlockOpenWrtFW4 = "openwrt-fw4"
const InitialBlockOpenWrtPolicy = "openwrt-fw4-policy"
const InitialBlockOpenWrtRouted = "openwrt-fw4-routed"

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
	Platform          string `json:"platform,omitempty"`
	InputGeneration   uint64 `json:"inputGeneration,omitempty"`
	// Only OpenWrt successors set this. First assignments retain their
	// immutable key and the original permit encoding.
	PreviousRevision uint64 `json:"previousRevision,omitempty"`
}

// InitialBlockAssignment includes the artifact when the permit references
// a release. The bytes have been scoped by the live intent authority.
type InitialBlockAssignment struct {
	Permit             InitialBlockPermit
	Artifact           []byte
	OpenWrtPredecessor *SignedOpenWrtBlockInstallation
}

// SealedBlockAssignment binds a historical permit to a checkpoint held by
// the independent recovery authority.
type SealedBlockAssignment struct {
	Permit           InitialBlockPermit
	CheckpointDigest string
	Artifact         []byte
}
