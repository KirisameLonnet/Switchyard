package domain

// LinuxResourceScope identifies a node and network namespace, not an alias.
type LinuxResourceScope struct {
	NodeID             string
	NetworkNamespaceID string
}

type LinuxResourceFamily string

const (
	LinuxIPv4 LinuxResourceFamily = "ipv4"
	LinuxIPv6 LinuxResourceFamily = "ipv6"
	// LinuxAllFamilies represents the shared mark domain, including writers
	// outside IPv4/IPv6-specific hooks, within the network namespace.
	LinuxAllFamilies LinuxResourceFamily = "all"
)

type LinuxResourceKind string

const (
	LinuxMarkMask     LinuxResourceKind = "mark-mask"
	LinuxRouteTable   LinuxResourceKind = "route-table"
	LinuxRulePriority LinuxResourceKind = "rule-priority"
)

// LinuxResourceValue represents exactly one resource. Mark masks use Mask;
// route-table IDs and RPDB priorities use Number. Mark leases cover all IP
// families; observed marks may have IPv4, IPv6 or all-family provenance.
type LinuxResourceValue struct {
	Kind   LinuxResourceKind
	Family LinuxResourceFamily
	Mask   uint32
	Number uint32
}

// LinuxResourceClaim identifies the exact authority lease needed for one
// proposed resource use. A claim is not an allocation or installation.
type LinuxResourceClaim struct {
	TenantID string
	Scope    LinuxResourceScope
	LeaseID  string
	Value    LinuxResourceValue
}

// LinuxResourceLease identifies exactly one resource value within the scope;
// the same tenant and lease ID cannot identify an additional value or kind.
type LinuxResourceLease struct {
	TenantID      string
	Scope         LinuxResourceScope
	LeaseID       string
	Value         LinuxResourceValue
	SourceVisible bool // Caller-verified disclosure authorization for this source.
}

type LinuxObservedOwner string

const (
	// LinuxOwnerLease requires a caller-verified tenant and lease attribution.
	LinuxOwnerLease LinuxObservedOwner = "lease"
	// LinuxOwnerThirdParty is a caller-verified non-Switchyard occupant.
	LinuxOwnerThirdParty LinuxObservedOwner = "third-party"
	// LinuxOwnerUnknown does not claim who controls the observed resource.
	LinuxOwnerUnknown LinuxObservedOwner = "unknown"
)

type LinuxObservedResource struct {
	Scope         LinuxResourceScope
	Value         LinuxResourceValue
	SourceID      string
	Owner         LinuxObservedOwner
	TenantID      string
	LeaseID       string
	SourceVisible bool // Caller-verified disclosure authorization for this source.
}

// LinuxResourceEvidence is an external assertion about one scoped snapshot.
// Complete covers all three resource kinds and every relevant family in that
// namespace: all tenants for lease evidence, and all observed third-party and
// tenant writers for observation evidence, including non-IP mark writers.
// Verified, Complete and Fresh must be established by the caller. A digest
// identifies caller-supplied evidence; this computation does not verify
// underlying bytes, observations, freshness, or authority.
type LinuxResourceEvidence struct {
	Scope    LinuxResourceScope
	SourceID string
	Version  string
	Digest   string
	Verified bool
	Complete bool
	Fresh    bool
}

type LinuxResourcePreflightInput struct {
	Claim               LinuxResourceClaim
	LeaseEvidence       LinuxResourceEvidence
	ObservationEvidence LinuxResourceEvidence
	// Consistent is the caller-verified relationship between the two snapshots;
	// it does not itself prove that either remains current at execution time.
	Consistent bool
	Leases     []LinuxResourceLease
	Observed   []LinuxObservedResource
}

type LinuxResourcePreflightStatus string

const (
	LinuxResourceNoObservedConflict LinuxResourcePreflightStatus = "no-observed-conflict"
	LinuxResourceConflict           LinuxResourcePreflightStatus = "ownership-conflict"
	LinuxResourceUnknown            LinuxResourcePreflightStatus = "unknown"
)

type LinuxResourceDiagnostic struct {
	Code     string
	SourceID string // Only disclosed for a verified, authorized same-tenant source.
}

// LinuxResourcePreflight is not proof a resource is free, allocated, stable,
// supported or safe to install. Private competing sources are redacted.
type LinuxResourcePreflight struct {
	Status                    LinuxResourcePreflightStatus
	Diagnostics               []LinuxResourceDiagnostic
	MatchedObservationSources []string // Only verified, authorized same-tenant source IDs.
}
