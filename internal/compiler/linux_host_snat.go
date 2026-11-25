package compiler

import (
	"net/netip"

	"switchyard/internal/domain"
)

// A native Linux ingress may use an independently owned, existing source
// translation downstream. The local program keeps matching the original IP.
type linuxHostSNAT struct {
	RouteIndex int        `json:"routeIndex"`
	NodeID     string     `json:"nodeId"`
	LeaseID    string     `json:"leaseId"`
	Translated netip.Addr `json:"translatedSource"`
}

type hostNATSource struct {
	scope            compileNodeScope
	subject, ingress string
	address          netip.Addr
}

func pinHostSNATSource(translations map[netip.Addr]hostNATSource, translated netip.Addr, source hostNATSource) bool {
	prior, seen := translations[translated]
	if seen && prior != source {
		return false
	}
	translations[translated] = source
	return true
}

// The path validator has already proved that the translation belongs to the
// tenant and that return traffic inverts it at the same lease and node.
func existingHostSNAT(path domain.PathWitnessInput, key hostPathKey,
	managed map[string]bool, translations map[netip.Addr]hostNATSource) (*linuxHostSNAT, error) {
	if len(path.NATLeases) == 0 {
		return nil, nil
	}
	diagnostic := CompileDiagnostic{Code: "unsupported-capability", NodeID: key.scope.node, Field: "inventory.witnesses.natLeases",
		Details: "a routed class needs one exact address-only source translation on an existing external node"}
	lease := path.NATLeases[0]
	if len(path.NATLeases) != 1 || managed[lease.NodeID] || key.sourceLast.IsValid() {
		return nil, diagnostic
	}
	var selected domain.ForwardingSelection
	for _, hop := range path.ForwardHops {
		if hop.NATLeaseID != lease.ID {
			continue
		}
		if selected.StateID != "" {
			return nil, diagnostic
		}
		selected = hop.Selection
	}
	if selected.StateID == "" {
		return nil, diagnostic
	}
	packets := make(map[string]domain.PathPacketContext, len(path.PacketContexts))
	for _, packet := range path.PacketContexts {
		packets[packet.ID] = packet
	}
	before := pathBoundaryPacket(path.Trace.Forward, selected.StateID, packets)
	after := pathBoundaryPacket(path.Trace.Forward, selected.NextStateID, packets)
	if before.source != key.source || before.destination != after.destination || !validHostSNATAddress(key.source, after.source) {
		return nil, diagnostic
	}
	if !pinHostSNATSource(translations, after.source, hostNATSource{key.scope, key.subject, key.iif, key.source}) {
		return nil, CompileDiagnostic{Code: "ambiguous-identity", NodeID: lease.NodeID, Field: "inventory.witnesses.natLeases",
			Details: "one translated source address covers distinct ingress identities"}
	}
	return &linuxHostSNAT{NodeID: lease.NodeID, LeaseID: lease.ID, Translated: after.source}, nil
}

func validHostSNATAddress(original, translated netip.Addr) bool {
	return original != translated && original.BitLen() == translated.BitLen() &&
		domain.ValidLinuxUnicastRange(translated, translated)
}

func validHostSNATs(plan LinuxHostNativePlan) bool {
	for i, snat := range plan.ExistingSNAT {
		if snat.RouteIndex < 0 || snat.RouteIndex >= len(plan.Program.Routes) || i > 0 && plan.ExistingSNAT[i-1].RouteIndex >= snat.RouteIndex ||
			!validPlanID(snat.NodeID) || !validPlanID(snat.LeaseID) || snat.NodeID == plan.Program.NodeID {
			return false
		}
		route := plan.Program.Routes[snat.RouteIndex]
		if route.SourceLast.IsValid() || !validHostSNATAddress(route.Source, snat.Translated) {
			return false
		}
	}
	return true
}
