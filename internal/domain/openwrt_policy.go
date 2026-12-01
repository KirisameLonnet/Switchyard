package domain

// OpenWrtPolicyProgram reuses the resolved multi-ingress, multi-egress routing
// program. The adapter persists both chains through one native fw4 include;
// allowed traffic returns to the operator's ordinary firewall decisions.
type OpenWrtPolicyProgram struct {
	SchemaVersion string              `json:"schemaVersion"`
	Lease         OpenWrtForwardLease `json:"lease"`
	Routing       LinuxRoutedProgram  `json:"routing"`
	Scope         *LinuxBlockScope    `json:"scope,omitempty"`
}

const OpenWrtPolicyProgramVersion = "switchyard.openwrt-policy.v2"
