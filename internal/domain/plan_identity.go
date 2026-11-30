package domain

// NativeStage names the operation order shared by native plan backends.
type NativeStage string

const (
	PrepareEgress       NativeStage = "prepare-egress"
	PrepareReturn       NativeStage = "prepare-return"
	ProtectIngress      NativeStage = "protect-ingress"
	ActivateIngress     NativeStage = "activate-ingress"
	UnmanageIngress     NativeStage = "unmanage-ingress"
	WaitForConnections  NativeStage = "wait-for-connections"
	CleanupOldResources NativeStage = "cleanup-old-resources"
)

// NativePlanStep binds a backend operation to a specific node and immutable
// artifact. Prerequisites name steps that must confirm before this one runs.
type NativePlanStep struct {
	ID             string      `json:"id"`
	NodeID         string      `json:"nodeId"`
	Stage          NativeStage `json:"stage"`
	ArtifactDigest string      `json:"artifactDigest"`
	Prerequisites  []string    `json:"prerequisites"`
}

// NativePlanIdentity binds verified compiler inputs, canonical IR and native
// artifacts. It identifies the plan used by a separate execution protocol.
type NativePlanIdentity struct {
	Hash      string
	Canonical []byte
	Steps     []NativePlanStep
}
