package domain

import (
	"net/netip"
	"regexp"
)

const (
	OPNsenseRuleEvidenceSchema = "switchyard.opnsense-rule-evidence.v1"
	OPNsenseScopedRuleVersion  = "26.1.11_10"
)

// SupportedOPNsenseSystemVersion accepts the validated OPNsense 26.1.11
// release family (both base 26.1.11 and 26.1.11_10 on FreeBSD 14.3-RELEASE-p16).
func SupportedOPNsenseSystemVersion(version string) bool {
	return version == "26.1.11" || version == OPNsenseScopedRuleVersion
}

var (
	opnsenseRuleUUID = regexp.MustCompile(`^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$`)
	opnsenseLease    = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
	opnsenseNativeID = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,32}$`)
)

type OPNsenseGateway struct {
	Name         string     `json:"name"`
	InterfaceKey string     `json:"interfaceKey"`
	Device       string     `json:"device"`
	NextHop      netip.Addr `json:"nextHop"`
}

type OPNsenseFilterRule struct {
	UUID            string          `json:"uuid"`
	Lease           string          `json:"lease"`
	ModelDigest     string          `json:"modelDigest"`
	Family          string          `json:"family"`
	InterfaceKey    string          `json:"interfaceKey"`
	Device          string          `json:"device"`
	Sequence        uint32          `json:"sequence"`
	Protocol        string          `json:"protocol"`
	Source          netip.Addr      `json:"source"`
	Destination     netip.Addr      `json:"destination"`
	DestinationPort uint16          `json:"destinationPort"`
	CurrentGateway  OPNsenseGateway `json:"currentGateway"`
	TargetGateway   OPNsenseGateway `json:"targetGateway"`
}

type OPNsenseRuleEvidence struct {
	SchemaVersion  string             `json:"schemaVersion"`
	SystemVersion  string             `json:"systemVersion"`
	Rule           OPNsenseFilterRule `json:"rule"`
	PFRulePosition uint32             `json:"pfRulePosition"`
	PFRuleDigest   string             `json:"pfRuleSha256"`
	PFRulesDigest  string             `json:"pfRulesSha256"`
}

type OPNsenseRuleLease struct {
	UUID  string `json:"uuid"`
	Lease string `json:"lease"`
}

func (r OPNsenseRuleLease) Valid() bool {
	return opnsenseRuleUUID.MatchString(r.UUID) && opnsenseLease.MatchString(r.Lease)
}

type OPNsensePlanPermit struct {
	NodeRecoveryScope
	OperationID             string              `json:"operationId"`
	AuthorityEpoch          string              `json:"authorityEpoch"`
	AuthorityGeneration     uint64              `json:"authorityGeneration"`
	NodeFence               uint64              `json:"nodeFence"`
	ReleaseResourceID       string              `json:"releaseResourceId"`
	ReleaseWorkID           string              `json:"releaseWorkId"`
	TargetRevision          uint64              `json:"targetRevision"`
	ExpectedCurrentRevision uint64              `json:"expectedCurrentRevision"`
	InputGeneration         uint64              `json:"inputGeneration"`
	PlanHash                string              `json:"planHash"`
	ArtifactDigest          string              `json:"artifactDigest"`
	ExpiresAt               string              `json:"expiresAt"`
	Leases                  []OPNsenseRuleLease `json:"leases"`
}

func ValidOPNsenseRuleScope(uuid, lease, target string) bool {
	return opnsenseRuleUUID.MatchString(uuid) && opnsenseLease.MatchString(lease) && opnsenseNativeID.MatchString(target)
}

func (e OPNsenseRuleEvidence) Valid() bool {
	return e.SchemaVersion == OPNsenseRuleEvidenceSchema && SupportedOPNsenseSystemVersion(e.SystemVersion) &&
		e.Rule.Valid() && e.PFRulePosition != 0 && proofDigest(e.PFRuleDigest) && proofDigest(e.PFRulesDigest)
}

func (r OPNsenseFilterRule) Valid() bool {
	if !ValidOPNsenseRuleScope(r.UUID, r.Lease, r.TargetGateway.Name) || !proofDigest(r.ModelDigest) ||
		!opnsenseNativeID.MatchString(r.InterfaceKey) || !opnsenseNativeID.MatchString(r.Device) ||
		r.Sequence == 0 || r.Sequence > 999999 || (r.Protocol != "tcp" && r.Protocol != "udp") || r.DestinationPort == 0 ||
		!validOPNsenseAddress(r.Source, r.Family) || !validOPNsenseAddress(r.Destination, r.Family) {
		return false
	}
	return r.CurrentGateway.valid(r.Family) && r.TargetGateway.valid(r.Family)
}

func (g OPNsenseGateway) valid(family string) bool {
	return opnsenseNativeID.MatchString(g.Name) && opnsenseNativeID.MatchString(g.InterfaceKey) &&
		opnsenseNativeID.MatchString(g.Device) && validOPNsenseAddress(g.NextHop, family)
}

func validOPNsenseAddress(address netip.Addr, family string) bool {
	return address.IsValid() && !address.Is4In6() && address.Zone() == "" &&
		(address.IsGlobalUnicast() || address.IsLinkLocalUnicast()) &&
		(family == "inet" && address.Is4() || family == "inet6" && address.Is6())
}
