package domain

import (
	"net/netip"
	"slices"
)

const OpenWrtRoutedProgramVersion = "switchyard.openwrt-fw4-routed.v1"

type OpenWrtRoutedPair struct {
	Source      netip.Addr `json:"source"`
	Destination netip.Addr `json:"destination"`
	Gateway     netip.Addr `json:"gateway"`
}

// OpenWrtRoutedProgram carries exact approved flows for one lease. Path
// availability and ownership are independently verified by the consumer.
type OpenWrtRoutedProgram struct {
	SchemaVersion string              `json:"schemaVersion"`
	Lease         OpenWrtForwardLease `json:"lease"`
	Ingress       string              `json:"ingress"`
	Egress        string              `json:"egress"`
	Mark          uint32              `json:"mark"`
	Mask          uint32              `json:"mask"`
	Sources       []netip.Prefix      `json:"sources"`
	Pairs         []OpenWrtRoutedPair `json:"pairs"`
}

// OpenWrtRoutedPreparation pins the native base and both proposed chains.
// RoutingDigest is independent of the fw4 state replaced during activation.
type OpenWrtRoutedPreparation struct {
	SchemaVersion              string                   `json:"schemaVersion"`
	Program                    OpenWrtRoutedProgram     `json:"program"`
	Expected                   OpenWrtForwardBlockPrior `json:"expected"`
	PathDigest                 string                   `json:"pathSha256"`
	RoutingDigest              string                   `json:"routingSha256"`
	ReplyDigest                string                   `json:"replySha256,omitempty"`
	ClassifierJumpDigest       string                   `json:"classifierJumpSha256"`
	ActiveClassifierDigest     string                   `json:"activeClassifierSha256"`
	CandidateDefinitionsDigest string                   `json:"candidateDefinitionsSha256"`
	CandidateFW4Digest         string                   `json:"candidateFW4Sha256"`
}

func (p OpenWrtRoutedProgram) Valid() bool {
	if p.SchemaVersion != OpenWrtRoutedProgramVersion || !p.Lease.Valid() ||
		!validOpenWrtIdentifier(p.Ingress, 15) || !validOpenWrtIdentifier(p.Egress, 15) ||
		p.Ingress == "." || p.Ingress == ".." || p.Egress == "." || p.Egress == ".." || p.Ingress == p.Egress ||
		p.Mark == 0 || p.Mask == 0 || p.Mark & ^p.Mask != 0 || len(p.Sources) < 1 || len(p.Sources) > 4096 ||
		len(p.Pairs) < 1 || len(p.Pairs) > 2 {
		return false
	}
	for i, prefix := range p.Sources {
		if !prefix.IsValid() || prefix != prefix.Masked() || prefix.Bits() == 0 || !validOpenWrtRouteIP(prefix.Addr()) ||
			i > 0 && (p.Sources[i-1].Addr().Compare(prefix.Addr()) >= 0 || p.Sources[i-1].Overlaps(prefix)) {
			return false
		}
	}
	for i, pair := range p.Pairs {
		if !validOpenWrtRouteIP(pair.Source) || !validOpenWrtRouteIP(pair.Destination) || !validOpenWrtRouteIP(pair.Gateway) ||
			pair.Source.BitLen() != pair.Destination.BitLen() || pair.Source.BitLen() != pair.Gateway.BitLen() ||
			(i > 0 && p.Pairs[i-1].Source.BitLen() >= pair.Source.BitLen()) ||
			!slices.ContainsFunc(p.Sources, func(prefix netip.Prefix) bool { return prefix.Contains(pair.Source) }) {
			return false
		}
	}
	return true
}

func validOpenWrtRouteIP(a netip.Addr) bool {
	return a.IsGlobalUnicast() && !a.Is4In6() && a.Zone() == ""
}
