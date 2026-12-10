//go:build linux

package linuxroute

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"runtime"
	"slices"

	"golang.org/x/sys/unix"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/inventory"
)

type RoutedObservation struct {
	PairCount           int    `json:"pairCount"`
	UnavailableEgresses int    `json:"verifiedUnavailableEgresses,omitempty"`
	Digest              string `json:"observationSha256"`
}

var ErrReturnPath = errors.New("directly attached return path could not be verified")
var ErrEgressAvailability = errors.New("leased unavailable egress does not have an empty native route table")

type routedPairState struct {
	Ingress   inventory.LocalInterfaceObservation
	Egress    inventory.LocalInterfaceObservation
	Forward   inventory.LocalRoute
	Return    *inventory.LocalRoute `json:",omitempty"`
	WireGuard *WireGuardObservation `json:",omitempty"`
}

type unavailableEgressState struct {
	Interface inventory.LocalInterfaceObservation
	WireGuard *WireGuardObservation `json:",omitempty"`
}

type routedProgramSnapshot struct {
	pairs       []routedPairState
	rules       []inventory.LinuxRuleObservation
	unavailable []unavailableEgressState
}

// InspectProgram measures each admitted packet pair. The supported return
// lease is the directly attached ingress path in an explicitly named table.
func InspectProgram(ctx context.Context, program domain.LinuxRoutedProgram, device, inode uint64, returnTable uint32) (RoutedObservation, error) {
	if returnTable == 0 || returnTable == unix.RT_TABLE_LOCAL {
		return RoutedObservation{}, ErrScope
	}
	return inspectProgram(ctx, program, device, inode, returnTable)
}

// InspectEgressProgram measures the compiled forward selections and unavailable
// egresses. Every read is scoped to the expected namespace. Reply routing and
// filter installation are checked by their own stages.
func InspectEgressProgram(ctx context.Context, program domain.LinuxRoutedProgram, device, inode uint64) (RoutedObservation, error) {
	if program.NodeID == "" || program.NamespaceID == "" || program.DevicePolicy == nil && len(program.Routes)+len(program.UnavailableEgresses) == 0 {
		return RoutedObservation{}, ErrScope
	}
	return inspectProgram(ctx, program, device, inode, 0)
}

func InspectRetiringMeshProgram(ctx context.Context, program domain.LinuxRoutedProgram, device, inode uint64) (RoutedObservation, error) {
	if ctx == nil || program.NodeID == "" || program.NamespaceID == "" || !program.GuardNextHop || program.DevicePolicy != nil || program.MeshRetirementOf == "" ||
		len(program.Routes)+len(program.ManagedSources)+len(program.UnavailableEgresses) != 0 {
		return RoutedObservation{}, ErrScope
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if !routeNamespaceMatches(device, inode) {
		return RoutedObservation{}, ErrScope
	}
	// There are no egress lookups to attest. Selection rules are removed
	// during activation and attested separately in its signed receipt.
	return egressProgramObservation(program, routedProgramSnapshot{})
}

func inspectProgram(ctx context.Context, program domain.LinuxRoutedProgram, device, inode uint64, returnTable uint32) (RoutedObservation, error) {
	var empty RoutedObservation
	if ctx == nil {
		return empty, ErrScope
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if !routeNamespaceMatches(device, inode) {
		return empty, ErrScope
	}
	withRouteDump := returnTable == 0 || len(program.UnavailableEgresses) != 0 || slices.ContainsFunc(program.Routes, routeHasBounds)
	var result RoutedObservation
	read := func() error {
		var err error
		result, err = inspectStableProgram(ctx, program, returnTable, withRouteDump)
		return err
	}
	if withRouteDump {
		if err := inventory.ObserveStableLocalRouting(ctx, read); err != nil {
			if errors.Is(err, inventory.ErrLocalRoutingChanged) {
				return empty, ErrDrift
			}
			return empty, err
		}
	} else if err := read(); err != nil {
		return empty, err
	}
	return result, nil
}

func inspectStableProgram(ctx context.Context, program domain.LinuxRoutedProgram, returnTable uint32, withRouteDump bool) (RoutedObservation, error) {
	var empty RoutedObservation
	before, err := inspectProgramSnapshot(ctx, program, returnTable, withRouteDump)
	if err != nil {
		return empty, err
	}
	after, err := inspectProgramSnapshot(ctx, program, returnTable, withRouteDump)
	if err != nil || !reflect.DeepEqual(before, after) {
		return empty, ErrDrift
	}
	if returnTable == 0 {
		return egressProgramObservation(program, after)
	}
	witness, err := json.Marshal(struct {
		Pairs       []routedPairState
		Rules       []inventory.LinuxRuleObservation
		Unavailable []domain.LinuxUnavailableEgress `json:",omitempty"`
	}{Pairs: after.pairs, Rules: after.rules, Unavailable: program.UnavailableEgresses})
	if err != nil {
		return empty, ErrDrift
	}
	digest := sha256.Sum256(witness)
	return RoutedObservation{PairCount: len(after.pairs), UnavailableEgresses: len(program.UnavailableEgresses), Digest: hex.EncodeToString(digest[:])}, nil
}

func egressProgramObservation(program domain.LinuxRoutedProgram, observed routedProgramSnapshot) (RoutedObservation, error) {
	witness, err := json.Marshal(struct {
		Program     domain.LinuxRoutedProgram
		Pairs       []routedPairState
		Rules       []inventory.LinuxRuleObservation
		Unavailable []unavailableEgressState `json:",omitempty"`
	}{program, observed.pairs, observed.rules, observed.unavailable})
	if err != nil {
		return RoutedObservation{}, ErrDrift
	}
	digest := sha256.Sum256(append([]byte("switchyard.linux-route-egress-observation.v2\x00"), witness...))
	return RoutedObservation{PairCount: len(observed.pairs), UnavailableEgresses: len(observed.unavailable), Digest: hex.EncodeToString(digest[:])}, nil
}

func inspectProgramSnapshot(ctx context.Context, program domain.LinuxRoutedProgram, returnTable uint32, withRouteDump bool,
) (routedProgramSnapshot, error) {
	var empty routedProgramSnapshot
	withReturn := returnTable != 0
	interfaces, err := inventory.ObserveLocalInterfaces(ctx)
	if err != nil {
		return empty, ErrScope
	}
	byName := make(map[string]inventory.LocalInterfaceObservation, len(interfaces))
	for _, iface := range interfaces {
		byName[iface.Name] = iface
	}
	rules, err := inventory.ObserveLocalRules(ctx)
	if err != nil {
		return empty, ErrGuard
	}
	wireGuard, err := observeProgramWireGuard(ctx, program.Routes)
	if err != nil {
		return empty, err
	}
	var tables []inventory.LocalRoute
	if withRouteDump {
		dump, err := inventory.ObserveLocalRoutes(ctx)
		if err != nil {
			return empty, fmt.Errorf("%w: %w", ErrPathRange, err)
		}
		tables = dump.Routes
	}
	result := routedProgramSnapshot{pairs: make([]routedPairState, 0, len(program.Routes)), rules: rules.Rules}
	for _, blocked := range program.UnavailableEgresses {
		iface := byName[blocked.Interface]
		if iface.IfIndex <= 0 {
			return empty, ErrScope
		}
		family := "ipv4"
		if blocked.FamilyBits() == 128 {
			family = "ipv6"
		}
		lease := Lease{Mark: blocked.Mark, Mask: blocked.Mask, Table: blocked.Table, LookupPriority: blocked.LookupPriority, TerminalPriority: blocked.TerminalPriority}
		if !checkRules(rules.Rules, lease, family) {
			return empty, ErrGuard
		}
		if slices.ContainsFunc(tables, func(route inventory.LocalRoute) bool { return route.Family == family && route.Table == blocked.Table }) {
			return empty, ErrEgressAvailability
		}
		native := unavailableEgressState{Interface: iface}
		if peer := blocked.WireGuard; peer != nil {
			probe := WireGuardProbe{Interface: blocked.Interface, PeerDigest: peer.PeerKeyDigest}
			actual, err := readExpectedWireGuard(ctx, probe, *peer)
			if err != nil {
				return empty, err
			}
			if actual.InterfaceID != uint32(iface.IfIndex) || actual.MTU != uint32(iface.MTU) {
				return empty, ErrWireGuardPeer
			}
			native.WireGuard = &actual
		}
		if !withReturn {
			result.unavailable = append(result.unavailable, native)
		}
	}
	for _, source := range program.ManagedSources {
		if !byName[source.Interface].AdminUp {
			return empty, ErrScope
		}
	}
	for _, selection := range program.Routes {
		ingress, egress := byName[selection.Ingress], byName[selection.Egress]
		if selection.DeviceRoute && !pointToPointDevice(selection.Egress) || !ingress.AdminUp || !egress.AdminUp || !ingress.RunningFlag || !egress.RunningFlag ||
			ingress.IfIndex == egress.IfIndex || ingress.MTU < int(selection.MaxPacketBytes) || egress.MTU < int(selection.MaxPacketBytes) {
			return empty, ErrScope
		}
		lease := Lease{Ingress: selection.Ingress, Mark: selection.Mark, Mask: selection.Mask, Table: selection.Table,
			LookupPriority: selection.LookupPriority, TerminalPriority: selection.TerminalPriority}
		family := "ipv4"
		if selection.Source.Is6() {
			family = "ipv6"
		}
		if !checkRules(rules.Rules, lease, family) {
			return empty, ErrGuard
		}
		// A selector route must have every approved candidate's mark, table and
		// forward path installed, otherwise an approved switch at the node
		// would blackhole the group instead of moving it.
		if group, selected := compiler.SelectorOf(program, selection); selected {
			for _, candidate := range group.Candidates {
				if unavailableCandidate(program, candidate, family) {
					// A candidate this version published as unavailable must
					// keep its empty table and terminal rule; the local switch
					// is only allowed onto a verified path.
					continue
				}
				candidateLease := Lease{Ingress: selection.Ingress, Mark: candidate.Mark, Mask: candidate.Mask, Table: candidate.Table,
					LookupPriority: selection.LookupPriority, TerminalPriority: selection.TerminalPriority}
				if !checkRules(rules.Rules, candidateLease, family) {
					return empty, ErrGuard
				}
				candidatePacket := Packet{Source: selection.Source, Destination: selection.Destination, Gateway: candidate.Gateway,
					DeviceRoute: !candidate.Gateway.IsValid()}
				if _, ok := queryLeasedPath(ctx, candidateLease, candidatePacket, uint32(ingress.IfIndex), uint32(egress.IfIndex)); !ok {
					return empty, ErrPath
				}
			}
		}
		bounded := routeHasBounds(selection)
		if withReturn && (selection.Transport != nil || bounded) && !returnRulesIndependentOfTransport(rules.Rules, family, egress.Name) {
			return empty, ErrReturnPath
		}
		packet := Packet{Source: selection.Source, Destination: selection.Destination, Gateway: selection.Gateway, DeviceRoute: selection.DeviceRoute}
		var nativeWireGuard *WireGuardObservation
		if tunnel := selection.WireGuard; tunnel != nil {
			actual := wireGuard[wireGuardObservationKey{selection.Egress, tunnel.Local.PeerKeyDigest}]
			if actual.InterfaceID != uint32(egress.IfIndex) || actual.MTU != uint32(egress.MTU) {
				return empty, ErrWireGuardPeer
			}
			nativeWireGuard = &actual
			lease.WireGuard = &DirectWireGuard{PeerDigest: tunnel.Local.PeerKeyDigest, Endpoint: tunnel.Local.Endpoint,
				MTU: tunnel.Local.MTU, Protocol: tunnel.RouteProtocol}
		}
		readForward := func(packet Packet) (inventory.LocalRoute, bool) {
			in, out := uint32(ingress.IfIndex), uint32(egress.IfIndex)
			if selection.MeshOwned {
				return queryOwnedMeshRoute(ctx, lease, packet, in, out)
			}
			if lease.WireGuard != nil && selection.WireGuardPrefix.IsValid() {
				return queryDirectWireGuardPrefix(ctx, lease, packet, in, out, selection.WireGuardPrefix)
			}
			return queryLeasedPath(ctx, lease, packet, in, out)
		}
		forward, ok := readForward(packet)
		if !ok {
			if nativeWireGuard != nil {
				return empty, ErrDirectWireGuardPath
			}
			return empty, ErrPath
		}
		pair := routedPairState{Ingress: ingress, Egress: egress, Forward: forward, WireGuard: nativeWireGuard}
		if withReturn {
			back, ok := queryDirectReturn(ctx, selection.Destination, selection.Source, ingress, egress, returnTable)
			if !ok {
				return empty, ErrReturnPath
			}
			pair.Return = &back
		}
		if bounded || !withReturn {
			packet.Source, packet.Destination = selection.LastSource(), selection.LastDestination()
			rangeErr := ErrPathRange
			stableRange := stableBIRDRange
			if lease.WireGuard != nil {
				rangeErr, stableRange = ErrWireGuardRange, stableWireGuardRange
			}
			if selection.MeshOwned {
				rangeErr, stableRange = ErrMeshLease, stableOwnedMeshRoute
			}
			if bounded {
				if end, ok := readForward(packet); !ok || !reflect.DeepEqual(end, forward) {
					return empty, fmt.Errorf("%w: ending %s FIB differs", rangeErr, family)
				}
			}
			if !stableRange(tables, selection.Destination, packet.Destination, forward) {
				return empty, fmt.Errorf("%w: %s table contains an incompatible route", rangeErr, family)
			}
		}
		if bounded && withReturn {
			back := *pair.Return
			if end, ok := queryDirectReturn(ctx, packet.Destination, packet.Source, ingress, egress, returnTable); !ok ||
				!reflect.DeepEqual(end, back) {
				return empty, fmt.Errorf("%w: ending %s return FIB differs", ErrReturnPath, family)
			}
			if !stableReturnRoute(tables, rules.Rules, selection.Source, packet.Source, back) {
				return empty, fmt.Errorf("%w: %s return table contains an incompatible route", ErrReturnPath, family)
			}
		}
		result.pairs = append(result.pairs, pair)
	}
	return result, nil
}

// unavailableCandidate reports whether this version published the candidate
// as unavailable, so its dedicated table must stay empty.
func unavailableCandidate(program domain.LinuxRoutedProgram, candidate domain.LinuxSelectorCandidate, family string) bool {
	return slices.ContainsFunc(program.UnavailableEgresses, func(egress domain.LinuxUnavailableEgress) bool {
		bits := "ipv4"
		if egress.FamilyBits() == 128 {
			bits = "ipv6"
		}
		return egress.EgressID == candidate.EgressID && bits == family
	})
}

func routeHasBounds(route domain.LinuxRouteSelection) bool {
	return route.SourceLast.IsValid() || route.DestinationLast.IsValid()
}

func queryDirectReturn(ctx context.Context, remote, origin netip.Addr,
	ingress, egress inventory.LocalInterfaceObservation, returnTable uint32,
) (inventory.LocalRoute, bool) {
	back, err := inventory.QueryLocalFIB(ctx, inventory.LocalFIBQuery{
		Source: remote, Destination: origin, IngressIfIndex: uint32(egress.IfIndex),
		ExpectedIfIndex: uint32(ingress.IfIndex), ExpectedTable: returnTable,
	})
	return back.Route, err == nil && back.Status == inventory.LocalFIBMatch && !back.Route.Gateway.IsValid() &&
		back.Route.Destination.Bits() > 0 && back.Route.Destination.Contains(origin)
}

func returnRulesIndependentOfTransport(rules []inventory.LinuxRuleObservation, family, ingress string) bool {
	for _, rule := range rules {
		if rule.Family != family {
			continue
		}
		if rule.ExcludesIngress(ingress) {
			continue
		}
		if rule.Selector == "any" && rule.Action == "lookup" && rule.Table != nil && *rule.Table == unix.RT_TABLE_LOCAL &&
			rule.Priority == nil && slices.Equal(rule.Diagnostics, []string{"missing-priority"}) {
			continue
		}
		if rule.Unsupported || rule.Selector != "any" && rule.Selector != "mark" {
			return false
		}
	}
	return true
}
