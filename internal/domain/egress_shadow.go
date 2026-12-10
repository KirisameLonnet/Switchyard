package domain

import (
	"errors"
	"net/netip"
)

// ShadowMode is the node's execution mode. Shadow mode observes and reports
// only; every write inlet must refuse before touching native state.
type ShadowMode string

const (
	// ShadowModeActive installs and reconciles as usual.
	ShadowModeActive ShadowMode = "active"
	// ShadowModeShadow only observes. The compiler and executors refuse every
	// write to nftables, the RPDB, UCI, configd and DNS includes, so a shadow
	// run cannot change what it is measuring.
	ShadowModeShadow ShadowMode = "shadow"
)

// ParseShadowAddress parses a literal address a shadow flow names. Names are
// refused: a flow measured by the shadow run names an address the kernel can
// look up, never a hostname whose resolution would add another decision.
func ParseShadowAddress(value string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(value)
	if err != nil || !addr.IsValid() || addr.IsUnspecified() || addr.IsMulticast() || addr.Is4In6() ||
		addr.Zone() != "" || addr.IsLinkLocalUnicast() {
		return netip.Addr{}, ErrShadowAddress
	}
	return addr, nil
}

// ErrShadowAddress reports a shadow flow address that cannot be measured.
var ErrShadowAddress = errors.New("invalid shadow flow address")

func (m ShadowMode) Valid() bool { return m == ShadowModeActive || m == ShadowModeShadow }

// ShadowClassKind is one destination class the node compares. ListGroup is a
// registered address list group, DomainGroup a resolver domain group and
// Default the policy default action.
type ShadowClassKind string

const (
	ShadowClassListGroup   ShadowClassKind = "list-group"
	ShadowClassDomainGroup ShadowClassKind = "domain-group"
	ShadowClassDefault     ShadowClassKind = "default"
)

func (k ShadowClassKind) Valid() bool {
	return k == ShadowClassListGroup || k == ShadowClassDomainGroup || k == ShadowClassDefault
}

// ShadowClass is one device-independent destination class. NativeName is the
// operator's native name for the class, never a host or place branch.
type ShadowClass struct {
	Kind       ShadowClassKind `json:"kind"`
	NativeName string          `json:"nativeName"`
}

// ShadowFlow is one device's traffic class: the node's registered device or
// role with its native name, and one destination class.
type ShadowFlow struct {
	TenantID    string      `json:"tenantId"`
	NodeID      string      `json:"nodeId"`
	NamespaceID string      `json:"namespaceId"`
	DeviceID    string      `json:"deviceId"`
	DeviceName  string      `json:"deviceName"`
	DeviceRole  string      `json:"deviceRole,omitempty"`
	Class       ShadowClass `json:"class"`
	// Source and Destination are the literal addresses the node probes.
	Source      netip.Addr `json:"source"`
	Destination netip.Addr `json:"destination"`
}

// ShadowActualEgress is the egress a native read proves the flow uses today:
// its native interface and alias, with the routing table and mark the kernel
// selected. Mark is zero when the flow follows the main default route.
type ShadowActualEgress struct {
	EgressID   string `json:"egressId,omitempty"`
	NativeName string `json:"nativeName"`
	Table      uint32 `json:"table"`
	Mark       uint32 `json:"mark"`
	// Probe is the native read that proved the egress: route-get, nft-rule,
	// conntrack, pf-route-to or bird-default.
	Probe string `json:"probe"`
}

// ShadowCandidateEgress is the egress the candidate published version would
// select for the flow. It is a published approval, not a live observation.
type ShadowCandidateEgress struct {
	EgressID   string           `json:"egressId"`
	NativeName string           `json:"nativeName"`
	Table      uint32           `json:"table"`
	Mark       uint32           `json:"mark"`
	Position   SelectorPosition `json:"position"`
}

// ShadowDivergenceKind keeps a divergence machine-readable.
type ShadowDivergenceKind string

const (
	// ShadowDivergenceMove means the candidate selects another egress than the
	// one the node actually uses.
	ShadowDivergenceMove ShadowDivergenceKind = "move"
	// ShadowDivergenceUnknown means a native read could not prove the actual
	// egress. It is reported, never treated as a match.
	ShadowDivergenceUnknown ShadowDivergenceKind = "unknown"
	// ShadowDivergenceUnpublished means the candidate version publishes no
	// selector for this flow.
	ShadowDivergenceUnpublished ShadowDivergenceKind = "unpublished"
)

// ShadowDivergence is one device and destination class whose actual egress
// differs from the candidate. Actual is nil when a native read failed.
type ShadowDivergence struct {
	Flow      ShadowFlow             `json:"flow"`
	Kind      ShadowDivergenceKind   `json:"kind"`
	Candidate *ShadowCandidateEgress `json:"candidate,omitempty"`
	Actual    *ShadowActualEgress    `json:"actual,omitempty"`
	Reason    string                 `json:"reason,omitempty"`
}

// ShadowReport is the machine-readable result of one shadow run. It never
// carries a write instruction.
type ShadowReport struct {
	SchemaVersion string             `json:"schemaVersion"`
	Mode          ShadowMode         `json:"mode"`
	TenantID      string             `json:"tenantId"`
	NodeID        string             `json:"nodeId"`
	NamespaceID   string             `json:"namespaceId"`
	AuthorityID   string             `json:"authorityId"`
	Epoch         string             `json:"authorityEpoch"`
	Generation    uint64             `json:"authorityGeneration"`
	ObservedAt    string             `json:"observedAt"`
	Flows         []ShadowFlow       `json:"flows"`
	Divergences   []ShadowDivergence `json:"divergences"`
	// Matches names the egress each matching flow's native read proved.
	Matches map[string]string `json:"matches,omitempty"`
}

const ShadowReportVersion = "switchyard.shadow-report.v1"
