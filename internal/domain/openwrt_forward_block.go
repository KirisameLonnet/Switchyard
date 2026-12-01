package domain

import (
	"net/netip"
	"strings"
)

const OpenWrtForwardBlockVersion = "switchyard.openwrt-fw4-forward-block.v1"

type OpenWrtForwardLease struct {
	LeaseID          string `json:"leaseId"`
	NetworkInterface string `json:"networkInterface"`
}

type OpenWrtForwardBlockPrior struct {
	L3Device          string `json:"l3Device"`
	NetworkDigest     string `json:"networkSha256"`
	FirewallDigest    string `json:"firewallSha256"`
	DefinitionsDigest string `json:"definitionsSha256"`
	JumpDigest        string `json:"forwardJumpSha256"`
	ActiveChainDigest string `json:"activeChainSha256"`
}

type OpenWrtForwardBlockPlan struct {
	SchemaVersion         string                   `json:"schemaVersion"`
	Lease                 OpenWrtForwardLease      `json:"lease"`
	Expected              OpenWrtForwardBlockPrior `json:"expected"`
	SourcePrefixes        []netip.Prefix           `json:"sourcePrefixes"`
	PreviousReceiptDigest string                   `json:"previousReceiptSha256,omitempty"`
	Remove                bool                     `json:"remove,omitempty"`
	NeutralClassifier     bool                     `json:"neutralClassifier,omitempty"`
}

func (l OpenWrtForwardLease) Valid() bool {
	return len(l.LeaseID) > 0 && len(l.LeaseID) <= 24 && strings.IndexFunc(l.LeaseID, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_')
	}) < 0 && validOpenWrtIdentifier(l.NetworkInterface, 64)
}

func (p OpenWrtForwardBlockPrior) Valid() bool {
	if !validOpenWrtIdentifier(p.L3Device, 15) || p.L3Device == "." || p.L3Device == ".." {
		return false
	}
	return proofDigest(p.NetworkDigest) && proofDigest(p.FirewallDigest) &&
		proofDigest(p.DefinitionsDigest) && proofDigest(p.JumpDigest) && proofDigest(p.ActiveChainDigest)
}

func (p OpenWrtForwardBlockPlan) Valid() bool {
	if p.SchemaVersion != OpenWrtForwardBlockVersion || !p.Lease.Valid() || !p.Expected.Valid() ||
		len(p.SourcePrefixes) > 4096 ||
		(p.Remove && (p.SourcePrefixes == nil || len(p.SourcePrefixes) != 0 || p.PreviousReceiptDigest == "")) ||
		(!p.Remove && len(p.SourcePrefixes) == 0) ||
		(p.PreviousReceiptDigest != "" && !proofDigest(p.PreviousReceiptDigest)) {
		return false
	}
	for i, prefix := range p.SourcePrefixes {
		if !prefix.IsValid() || prefix != prefix.Masked() || prefix.Bits() == 0 || prefix.Addr().Is4In6() ||
			prefix.Addr().IsUnspecified() || prefix.Addr().IsMulticast() || prefix.Addr().IsLoopback() {
			return false
		}
		if i > 0 {
			before := p.SourcePrefixes[i-1]
			if before.Addr().Compare(prefix.Addr()) >= 0 || before.Overlaps(prefix) {
				return false
			}
		}
	}
	return true
}

func validOpenWrtIdentifier(value string, maxLength int) bool {
	return value != "" && len(value) <= maxLength && strings.IndexFunc(value, func(r rune) bool {
		return !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.' || r == '@')
	}) < 0
}
