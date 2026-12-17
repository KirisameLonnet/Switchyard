package domain

import "net/netip"

const OPNsensePolicyVersion = "switchyard.opnsense-policy.v2"
const OPNsensePolicyPreparationVersion = "switchyard.opnsense-policy-preparation.v2"

type OPNsensePolicySource struct {
	SubjectID    string       `json:"subjectId"`
	InterfaceKey string       `json:"interfaceKey"`
	Device       string       `json:"device"`
	Source       netip.Prefix `json:"source"`
}
type OPNsensePolicyEgress struct {
	ID         string          `json:"id"`
	Gateway    OPNsenseGateway `json:"gateway"`
	MinimumMTU uint32          `json:"minimumMtu"`
}
type OPNsensePolicyLease struct {
	ID         string `json:"id"`
	AnchorUUID string `json:"anchorUuid"`
	Sequence   uint32 `json:"sequence"`
}
type OPNsensePolicyModel struct {
	TenantID      string                 `json:"tenantId"`
	NodeID        string                 `json:"nodeId"`
	NamespaceID   string                 `json:"namespaceId"`
	SystemVersion string                 `json:"systemVersion"`
	Lease         OPNsensePolicyLease    `json:"lease"`
	Scope         LinuxBlockScope        `json:"scope"`
	Sources       []OPNsensePolicySource `json:"sources"`
	Egresses      []OPNsensePolicyEgress `json:"egresses"`
	RemovalOf     string                 `json:"removalOf,omitempty"`
	DNSResolver   *OPNsenseDNSResolver   `json:"dnsResolver,omitempty"`
}

type OPNsenseDNSResolver struct {
	Scope              DNSResolverScope `json:"scope"`
	IngressDevice      string           `json:"ingressDevice"`
	IdleTimeoutSeconds uint32           `json:"idleTimeoutSeconds"`
}

type OPNsenseDNSPolicy struct {
	Groups     []DNSDomainGroup   `json:"groups"`
	Conditions []DNSRuleCondition `json:"conditions"`
	ScopedMesh bool               `json:"scopedMesh,omitempty"`
}

type OPNsenseDNSBaseline struct {
	BaselineSHA256         string `json:"baselineSha256"`
	CurrentIncludeSHA256   string `json:"currentIncludeSha256,omitempty"`
	CandidateIncludeSHA256 string `json:"candidateIncludeSha256,omitempty"`
	ExternalSHA256         string `json:"externalSha256"`
}

type OPNsenseDNSChange struct {
	Previous  *OPNsenseDNSPolicy  `json:"previous,omitempty"`
	Native    OPNsenseDNSBaseline `json:"native"`
	Provision []string            `json:"provision,omitempty"`
}
type OPNsensePolicyRule struct {
	UUID string `json:"uuid"`
	// SelectorID names the policy group whose ordered candidates this rule
	// belongs to; CandidatePosition is its approved position. Both are empty
	// for a rule that is fixed by the published version.
	SelectorID        string  `json:"selectorId,omitempty"`
	CandidatePosition *uint32 `json:"candidatePosition,omitempty"`
	// Disabled marks a preinstalled candidate that is not currently selected.
	// PF renders only enabled rows, so a switch flips these flags in one
	// native configuration commit.
	Disabled bool `json:"disabled,omitempty"`
	// TableBacked marks a row the ordered large-list path emitted, where the
	// destination is one owned PF table. The pre-existing classifier keeps
	// its inline rendering even when a merged list exceeds the table
	// threshold, so an already signed program never changes shape.
	TableBacked bool `json:"tableBacked,omitempty"`
	// Table is the stable PF table name of a table-backed row. It is derived
	// from the lease, the rule and the address family, never from the members,
	// so a list refresh that changes only members leaves the row, its
	// identity and the rule group digest unchanged.
	Table        string           `json:"table,omitempty"`
	SubjectID    string           `json:"subjectId"`
	RuleID       string           `json:"ruleId"`
	InterfaceKey string           `json:"interfaceKey"`
	Device       string           `json:"device"`
	Source       netip.Prefix     `json:"source"`
	Destinations []netip.Prefix   `json:"destinations"`
	Protocol     *uint8           `json:"protocol,omitempty"`
	Ports        *PortRange       `json:"ports,omitempty"`
	Action       ActionKind       `json:"action"`
	EgressID     string           `json:"egressId,omitempty"`
	Gateway      *OPNsenseGateway `json:"gateway,omitempty"`
	DNSAlias     string           `json:"dnsAlias,omitempty"`
}

// OPNsensePolicyTable is one owned PF table. Its name is stable for one rule
// source, so a list refresh replaces the members of the same table in one
// atomic operation.
type OPNsensePolicyTable struct {
	Name    string         `json:"name"`
	Members []netip.Prefix `json:"members"`
}

type OPNsensePolicyProgram struct {
	SchemaVersion string               `json:"schemaVersion"`
	Model         OPNsensePolicyModel  `json:"model"`
	Rules         []OPNsensePolicyRule `json:"rules"`
	DNS           *OPNsenseDNSPolicy   `json:"dns,omitempty"`
}

// OPNsenseMeshLocalBaseline names the installed device-policy rules that a
// mesh program must carry forward in the same native group.
type OPNsenseMeshLocalBaseline struct {
	Installation SignedOPNsenseInstallation `json:"installation"`
	Program      OPNsensePolicyProgram      `json:"program"`
}

func (b OPNsenseMeshLocalBaseline) ValidFor(scope NodeRecoveryScope) bool {
	i := b.Installation.Installation
	p := i.Permit
	m := b.Program.Model
	return i.SchemaVersion == OPNsenseReceiptVersion && b.Installation.Signature != "" &&
		proofDigest(i.RulesDigest) && proofDigest(i.ManagementDigest) && i.AuthorityID != "" &&
		p.NodeRecoveryScope == scope && p.ReleaseResourceID == EnrolledPolicyTargetResourceID(scope) &&
		p.TargetRevision != 0 && p.InputGeneration != 0 && p.NodeFence != 0 && proofDigest(p.ArtifactDigest) &&
		m.TenantID == scope.TenantID && m.NodeID == scope.NodeID && m.NamespaceID == scope.NamespaceID &&
		b.Program.SchemaVersion == OPNsensePolicyVersion
}

// OPNsenseStagedLocalBaseline preserves a local public revision across a
// later mesh publication. Its proof is an activation, never a standalone receipt.
type OPNsenseStagedLocalBaseline struct {
	Proof   StagedPFLocalProof     `json:"proof"`
	Program *OPNsensePolicyProgram `json:"program,omitempty"`
}

// PFContinuationProtection binds the scoped protection inputs and the hash
// of the program and state selectors the node must derive from them.
type PFContinuationProtection struct {
	Mesh          OPNsensePolicyProgram  `json:"mesh"`
	PreviousLocal *OPNsensePolicyProgram `json:"previousLocal,omitempty"`
	NextLocal     *OPNsensePolicyProgram `json:"nextLocal,omitempty"`
	ProgramDigest string                 `json:"programSha256"`
}

type OPNsensePolicyPreparation struct {
	SchemaVersion          string                       `json:"schemaVersion"`
	Program                OPNsensePolicyProgram        `json:"program"`
	OriginalRows           []string                     `json:"originalRows"`
	CandidateGroupDigest   string                       `json:"candidateGroupSha256"`
	ProtectionGroupDigest  string                       `json:"protectionGroupSha256"`
	GroupBeforeDigest      string                       `json:"groupBeforeSha256"`
	ExternalModelDigest    string                       `json:"externalModelSha256"`
	NativeUnmanagedDigest  string                       `json:"nativeUnmanagedSha256"`
	NativeBeforeDigest     string                       `json:"nativeBeforeSha256"`
	NativeBaselineDigest   string                       `json:"nativeBaselineSha256,omitempty"`
	NativeCandidateDigest  string                       `json:"nativeCandidateSha256"`
	PathDigest             string                       `json:"pathSha256"`
	Removal                *OPNsensePolicyRemoval       `json:"removal,omitempty"`
	DNS                    *OPNsenseDNSChange           `json:"dns,omitempty"`
	MeshLocal              *OPNsenseMeshLocalBaseline   `json:"meshLocal,omitempty"`
	WithdrawFrom           *OPNsensePolicyProgram       `json:"withdrawFrom,omitempty"`
	TransitionGroupDigest  string                       `json:"transitionGroupSha256,omitempty"`
	StagedLocal            *OPNsenseStagedLocalBaseline `json:"stagedLocal,omitempty"`
	ContinuationProtection *PFContinuationProtection    `json:"pfContinuationProtection,omitempty"`
}

// IngressProtectionDigest denotes the group applied before the downstream
// stages cut over. A withdrawal protects the old scope until activation.
func (p OPNsensePolicyPreparation) IngressProtectionDigest() string {
	if p.WithdrawFrom != nil || p.ContinuationProtection != nil {
		return p.TransitionGroupDigest
	}
	return p.ProtectionGroupDigest
}

// SameNativeBaseline compares the full ordered PF rule set by its normalized
// fingerprint when one was present in the approved preparation. Older signed
// preparations retain their exact raw-root comparison.
func (p OPNsensePolicyPreparation) SameNativeBaseline(observed OPNsensePolicyPreparation) bool {
	if p.NativeBaselineDigest != "" {
		return p.NativeBaselineDigest == observed.NativeBaselineDigest
	}
	return p.NativeBeforeDigest == observed.NativeBeforeDigest
}

// OPNsensePolicyRemoval records the active predecessor and the exact disabled
// lease row restored when the last device leaves the deployment.
type OPNsensePolicyRemoval struct {
	Predecessor OPNsensePolicyProgram `json:"predecessor"`
	AnchorRow   string                `json:"anchorRow"`
}
