package compiler

import (
	"cmp"
	"reflect"
	"slices"
	"strings"

	"switchyard/internal/domain"
)

const (
	hostEgressAvailable   = "available"
	hostEgressUnavailable = "unavailable"
	hostEgressUnknown     = "unknown"
)

func compareHostEgress(a, b hostEgressCapability) int {
	if order := strings.Compare(a.ID, b.ID); order != 0 {
		return order
	}
	return cmp.Compare(a.familyBits(), b.familyBits())
}

func (cap hostEgressCapability) familyBits() int {
	if cap.WireGuard == nil {
		return cap.Gateway.BitLen()
	}
	switch cap.Family {
	case domain.PathIPv4:
		return 32
	case domain.PathIPv6:
		return 128
	}
	return 0
}

func (cap hostEgressCapability) validNextHop(schema string) bool {
	if cap.WireGuard == nil {
		return cap.Family == "" && validAddress(cap.Gateway) && cap.Gateway.IsGlobalUnicast()
	}
	tunnel := cap.WireGuard
	return supportsWireGuard(schema) && (cap.State == hostEgressAvailable || schema == LinuxWireGuardRangePlanSchema || schema == LinuxSelectorPlanSchema) &&
		!cap.Gateway.IsValid() && cap.familyBits() != 0 &&
		tunnel.Valid() && tunnel.Local.Interface == cap.Interface && validLinuxInterface(tunnel.Remote.Interface)
}

func validHostEgressCapabilities(egresses []hostEgressCapability, schema string) bool {
	withChoices := supportsHostEgressChoices(schema)
	if len(egresses) > domain.MaxLinuxRoutedEgresses || !withChoices && len(egresses) > 2 {
		return false
	}
	for i, path := range egresses {
		if !validPlanID(path.ID) || !validPlanID(path.LeaseID) || !validPlanID(path.RoutingContextID) ||
			!validLinuxInterface(path.Interface) || !path.validNextHop(schema) ||
			!validHostRouteSlots(path.Mark, path.Mask, path.Table, path.LookupPriority, path.TerminalPriority) {
			return false
		}
		if withChoices {
			if path.State != hostEgressAvailable && path.State != hostEgressUnavailable && path.State != hostEgressUnknown {
				return false
			}
		} else if path.State != "" {
			return false
		}
		for _, other := range egresses[:i] {
			if path.familyBits() != other.familyBits() {
				continue
			}
			if !withChoices || path.ID == other.ID || path.LeaseID == other.LeaseID || path.Table == other.Table ||
				(path.Mark^other.Mark)&path.Mask&other.Mask == 0 ||
				path.LookupPriority == other.LookupPriority || path.LookupPriority == other.TerminalPriority ||
				path.TerminalPriority == other.LookupPriority || path.TerminalPriority == other.TerminalPriority {
				return false
			}
		}
	}
	return true
}

func resolveHostEgressChoices(flows []hostRouteFlow, egresses []hostEgressCapability) ([]hostRouteFlow, []domain.LinuxUnavailableEgress, error) {
	availableByFamily := map[int]map[string]bool{32: {}, 128: {}}
	for _, cap := range egresses {
		if cap.State != hostEgressUnknown {
			availableByFamily[cap.familyBits()][cap.ID] = cap.State == hostEgressAvailable
		}
	}
	selected := make([]hostRouteFlow, 0, len(flows))
	type egressKey struct {
		id   string
		bits int
	}
	unavailable := make(map[egressKey]domain.LinuxUnavailableEgress)
	for _, flow := range flows {
		bits := flow.source.BitLen()
		available := availableByFamily[bits]
		choices := append([]string{flow.egress}, flow.alternatives...)
		for _, target := range choices {
			if _, known := available[target]; !known {
				return nil, nil, CompileDiagnostic{Code: "unknown-egress", Field: "intent.rules." + flow.rule,
					Details: "the selected scope has no definite availability for egress " + target}
			}
		}
		decision, err := selectAction(domain.Action{Kind: domain.ActionRoute, Egress: flow.egress, Alternatives: flow.alternatives}, available, flow.rule, false)
		if err != nil {
			return nil, nil, err
		}
		for _, target := range decision.Tried {
			if !available[target] {
				cap, _ := scopedHostEgress(egresses, target, bits)
				unavailable[egressKey{target, bits}] = cap.unavailable()
			}
		}
		if decision.Action == domain.ActionRoute {
			flow.egress = decision.Egress
			selected = append(selected, flow)
		}
	}
	var blocked []domain.LinuxUnavailableEgress
	for _, egress := range egresses {
		if probe, ok := unavailable[egressKey{egress.ID, egress.familyBits()}]; ok {
			blocked = append(blocked, probe)
		}
	}
	return selected, blocked, nil
}

func (cap hostEgressCapability) unavailable() domain.LinuxUnavailableEgress {
	proof := domain.LinuxUnavailableEgress{EgressID: cap.ID, LeaseID: cap.LeaseID, Interface: cap.Interface, Gateway: cap.Gateway,
		Mark: cap.Mark, Mask: cap.Mask, Table: cap.Table, LookupPriority: cap.LookupPriority, TerminalPriority: cap.TerminalPriority}
	if cap.WireGuard != nil {
		proof.Family, proof.WireGuard = cap.Family, &cap.WireGuard.Local
	}
	return proof
}

func verifyHostEgressChoices(row LinuxHostNativePlan, flows []hostRouteFlow, schema string) ([]hostRouteFlow, bool) {
	if !validHostEgressCapabilities(row.EgressAvailability, schema) || !slices.IsSortedFunc(row.EgressAvailability, compareHostEgress) {
		return nil, false
	}
	selected, blocked, err := resolveHostEgressChoices(flows, row.EgressAvailability)
	if err != nil || !slices.EqualFunc(blocked, row.Program.UnavailableEgresses, func(a, b domain.LinuxUnavailableEgress) bool {
		return reflect.DeepEqual(a, b)
	}) {
		return nil, false
	}
	for _, route := range row.Program.Routes {
		cap, ok := scopedHostEgress(row.EgressAvailability, route.EgressID, route.Source.BitLen())
		if !ok || cap.State != hostEgressAvailable || cap.LeaseID != route.EgressLeaseID || cap.Interface != route.Egress || cap.Gateway != route.Gateway ||
			!reflect.DeepEqual(cap.WireGuard, route.WireGuard) ||
			cap.Mark != route.Mark || cap.Mask != route.Mask || cap.Table != route.Table ||
			cap.LookupPriority != route.LookupPriority || cap.TerminalPriority != route.TerminalPriority {
			return nil, false
		}
	}
	return selected, true
}
