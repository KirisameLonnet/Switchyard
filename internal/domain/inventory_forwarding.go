package domain

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"slices"
)

const MaxInventoryForwardingSamples = 32
const InventoryForwardingLinuxModel = "linux-fib-untranslated.v1"
const InventoryForwardingOpenWrtTerminalModel = "openwrt-fw4-terminal-lease.v1"
const InventoryForwardingOPNsenseOriginModel = "opnsense-pf-origin-lease.v1"

type InventoryOPNsensePath struct {
	Rule    OPNsenseRuleEvidence `json:"rule"`
	NextHop OPNsenseReturnRoute  `json:"nextHop"`
	Return  OPNsenseReturnRoute  `json:"return"`
}

func (p InventoryOPNsensePath) Valid() bool {
	rule := p.Rule.Rule
	return p.Rule.Valid() && p.NextHop.Valid() && !p.NextHop.Gateway.IsValid() &&
		p.NextHop.Destination == rule.TargetGateway.NextHop && p.NextHop.Device == rule.TargetGateway.Device &&
		p.Return.Valid() && p.Return.Destination == rule.Source && p.Return.Device == rule.Device
}

func (p InventoryOPNsensePath) Digest() string {
	raw, _ := json.Marshal(p)
	hash := sha256.Sum256(append([]byte("switchyard.opnsense-observed-path.v1\x00"), raw...))
	return hex.EncodeToString(hash[:])
}

// InventoryForwardingSample is one exact forwarded host lookup. A terminal
// lease is scoped to a verified prepared fw4 policy and cannot prove transit.
type InventoryForwardingSample struct {
	Source       netip.Addr            `json:"source"`
	Destination  netip.Addr            `json:"destination"`
	IngressID    string                `json:"ingressId"`
	OutgoingID   string                `json:"outgoingId"`
	Table        uint32                `json:"table"`
	Prefix       netip.Prefix          `json:"selectedPrefix"`
	Gateway      netip.Addr            `json:"gateway,omitzero"`
	Model        string                `json:"model"`
	NativeSHA256 string                `json:"nativeSha256"`
	OPNsense     InventoryOPNsensePath `json:"opnsense,omitzero"`
}

func CompareInventoryForwarding(a, b InventoryForwardingSample) int {
	return cmp.Or(a.Source.Compare(b.Source), a.Destination.Compare(b.Destination), cmp.Compare(a.IngressID, b.IngressID),
		cmp.Compare(a.OPNsense.Rule.Rule.Protocol, b.OPNsense.Rule.Rule.Protocol),
		cmp.Compare(a.OPNsense.Rule.Rule.DestinationPort, b.OPNsense.Rule.Rule.DestinationPort))
}

func validForwardingSamples(samples []InventoryForwardingSample, interfaces []InventoryInterface) bool {
	if len(samples) == 0 {
		return true
	}
	if len(samples) > MaxInventoryForwardingSamples {
		return false
	}
	rows := make(map[string]InventoryInterface, len(interfaces))
	for _, i := range interfaces {
		rows[i.InterfaceID] = i
	}
	for i, sample := range samples {
		family := "ipv6"
		if sample.Source.Is4() {
			family = "ipv4"
		}
		ingress, outgoing := rows[sample.IngressID], rows[sample.OutgoingID]
		if ingress.InterfaceID == "" || outgoing.InterfaceID == "" ||
			ingress.Link == InventoryLinkDown || outgoing.Link == InventoryLinkDown ||
			!slices.Contains(ingress.AddressFamilies, family) || !slices.Contains(outgoing.AddressFamilies, family) ||
			!forwardingHost(sample.Source) || !forwardingHost(sample.Destination) || sample.Source.BitLen() != sample.Destination.BitLen() ||
			!sample.Prefix.IsValid() || sample.Prefix.Masked() != sample.Prefix || !sample.Prefix.Contains(sample.Destination) ||
			sample.Gateway.IsValid() && (sample.Gateway.Is4In6() || sample.Gateway.Zone() != "" || sample.Gateway.BitLen() != sample.Source.BitLen() ||
				!sample.Gateway.IsGlobalUnicast() && !sample.Gateway.IsLinkLocalUnicast()) ||
			!sample.validNativeModel(ingress, outgoing) ||
			!inventoryDigest(sample.NativeSHA256) ||
			i > 0 && CompareInventoryForwarding(samples[i-1], sample) >= 0 {
			return false
		}
	}
	return true
}

func (s InventoryForwardingSample) MatchesSource(source InventorySourceKind) bool {
	switch source {
	case InventoryLinuxNetlink:
		return s.Model == InventoryForwardingLinuxModel
	case InventoryOpenWrtNetifd:
		return s.Model == InventoryForwardingOpenWrtTerminalModel
	case InventoryOPNsenseConfigd:
		return s.Model == InventoryForwardingOPNsenseOriginModel
	default:
		return false
	}
}

func (s InventoryForwardingSample) validNativeModel(ingress, outgoing InventoryInterface) bool {
	if s.Model != InventoryForwardingOPNsenseOriginModel {
		return s.Table != 0 && s.OPNsense == (InventoryOPNsensePath{}) &&
			(s.MatchesSource(InventoryLinuxNetlink) || s.MatchesSource(InventoryOpenWrtNetifd))
	}
	p := s.OPNsense
	if s.Table != 0 || !p.Valid() || p.Digest() != s.NativeSHA256 {
		return false
	}
	r := p.Rule.Rule
	if s.Source == r.Source && s.Destination == r.Destination {
		return ingress.NativeName == r.Device && outgoing.NativeName == r.TargetGateway.Device &&
			s.Gateway == r.TargetGateway.NextHop && s.Prefix == netip.PrefixFrom(r.Destination, r.Destination.BitLen())
	}
	return s.Source == r.Destination && s.Destination == r.Source && ingress.NativeName == r.TargetGateway.Device &&
		outgoing.NativeName == r.Device && s.Gateway == p.Return.Gateway && s.Prefix == p.Return.Prefix
}

func forwardingHost(address netip.Addr) bool {
	return address.IsGlobalUnicast() && !address.Is4In6() && address.Zone() == ""
}
