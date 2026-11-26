package domain

import "net/netip"

const LinuxLocalRouteTable = 255

// LinuxReturnProgram pins one exact native prefix for each entry in the
// staged program's ordered Routes. The reversed packet tuple and interfaces
// come from that route entry.
type LinuxReturnProgram struct {
	Table          uint32                   `json:"table"`
	Prefixes       []netip.Prefix           `json:"prefixes"`
	TransitContext string                   `json:"transitRoutingContextId,omitempty"`
	Transit        []LinuxTransitReturnPath `json:"transit,omitempty"`
}

func (proof LinuxReturnProgram) Valid(program LinuxRoutedProgram) bool {
	if proof.Table == 0 || proof.Table == LinuxLocalRouteTable || len(proof.Prefixes)+len(proof.Transit) == 0 ||
		len(proof.Prefixes) != len(program.Routes) || (proof.TransitContext == "") != (len(proof.Transit) == 0) ||
		len(proof.Transit) > 2048 || proof.TransitContext != "" && !validRouteStageText(proof.TransitContext) {
		return false
	}
	for i, route := range program.Routes {
		prefix := proof.Prefixes[i]
		if !ValidLinuxReturnPrefix(prefix) || !prefix.Contains(route.Source) || !prefix.Contains(route.LastSource()) {
			return false
		}
	}
	for i, path := range proof.Transit {
		if !path.Valid(program.NodeID, proof.TransitContext) || i > 0 && proof.Transit[i-1].OrderKey() >= path.OrderKey() {
			return false
		}
	}
	return true
}

func ValidLinuxReturnPrefix(prefix netip.Prefix) bool {
	address := prefix.Addr()
	return prefix.IsValid() && prefix == prefix.Masked() && prefix.Bits() > 0 &&
		!address.Is4In6() && address.IsGlobalUnicast()
}
