package domain

import (
	"cmp"
	"net/netip"
	"slices"
)

const MaxInventoryForwardingSamples = 32
const InventoryForwardingLinuxModel = "linux-fib-untranslated.v1"
const InventoryForwardingOpenWrtTerminalModel = "openwrt-fw4-terminal-lease.v1"

// InventoryForwardingSample is one exact forwarded host lookup. A terminal
// lease is scoped to a verified prepared fw4 policy and cannot prove transit.
type InventoryForwardingSample struct {
	Source       netip.Addr   `json:"source"`
	Destination  netip.Addr   `json:"destination"`
	IngressID    string       `json:"ingressId"`
	OutgoingID   string       `json:"outgoingId"`
	Table        uint32       `json:"table"`
	Prefix       netip.Prefix `json:"selectedPrefix"`
	Gateway      netip.Addr   `json:"gateway,omitzero"`
	Model        string       `json:"model"`
	NativeSHA256 string       `json:"nativeSha256"`
}

func CompareInventoryForwarding(a, b InventoryForwardingSample) int {
	return cmp.Or(a.Source.Compare(b.Source), a.Destination.Compare(b.Destination), cmp.Compare(a.IngressID, b.IngressID))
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
			sample.Table == 0 || !sample.MatchesSource(InventoryLinuxNetlink) && !sample.MatchesSource(InventoryOpenWrtNetifd) ||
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
	default:
		return false
	}
}

func forwardingHost(address netip.Addr) bool {
	return address.IsGlobalUnicast() && !address.Is4In6() && address.Zone() == ""
}
