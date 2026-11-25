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
	Return    inventory.LocalRoute
	WireGuard *WireGuardObservation `json:",omitempty"`
}

// InspectProgram measures each admitted packet pair. The supported return
// lease is the directly attached ingress path in an explicitly named table.
func InspectProgram(ctx context.Context, program domain.LinuxRoutedProgram, device, inode uint64, returnTable uint32) (RoutedObservation, error) {
	var empty RoutedObservation
	if ctx == nil || returnTable == 0 || returnTable == unix.RT_TABLE_LOCAL {
		return empty, ErrScope
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if !routeNamespaceMatches(device, inode) {
		return empty, ErrScope
	}
	withRouteDump := len(program.UnavailableEgresses) != 0 || slices.ContainsFunc(program.Routes, routeHasBounds)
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
	before, rules, err := inspectProgramSnapshot(ctx, program, returnTable, withRouteDump)
	if err != nil {
		return empty, err
	}
	after, fresh, err := inspectProgramSnapshot(ctx, program, returnTable, withRouteDump)
	if err != nil || !reflect.DeepEqual(before, after) || !reflect.DeepEqual(rules, fresh) {
		return empty, ErrDrift
	}
	witness, err := json.Marshal(struct {
		Pairs       []routedPairState
		Rules       []inventory.LinuxRuleObservation
		Unavailable []domain.LinuxUnavailableEgress `json:",omitempty"`
	}{Pairs: after, Rules: fresh, Unavailable: program.UnavailableEgresses})
	if err != nil {
		return empty, ErrDrift
	}
	digest := sha256.Sum256(witness)
	return RoutedObservation{PairCount: len(after), UnavailableEgresses: len(program.UnavailableEgresses), Digest: hex.EncodeToString(digest[:])}, nil
}

func inspectProgramSnapshot(ctx context.Context, program domain.LinuxRoutedProgram, returnTable uint32, withRouteDump bool,
) ([]routedPairState, []inventory.LinuxRuleObservation, error) {
	interfaces, err := inventory.ObserveLocalInterfaces(ctx)
	if err != nil {
		return nil, nil, ErrScope
	}
	byName := make(map[string]inventory.LocalInterfaceObservation, len(interfaces))
	for _, iface := range interfaces {
		byName[iface.Name] = iface
	}
	rules, err := inventory.ObserveLocalRules(ctx)
	if err != nil {
		return nil, nil, ErrGuard
	}
	wireGuard, err := observeProgramWireGuard(ctx, program.Routes)
	if err != nil {
		return nil, nil, err
	}
	var tables []inventory.LocalRoute
	if withRouteDump {
		dump, err := inventory.ObserveLocalRoutes(ctx)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %w", ErrPathRange, err)
		}
		tables = dump.Routes
	}
	for _, blocked := range program.UnavailableEgresses {
		iface := byName[blocked.Interface]
		if iface.IfIndex <= 0 {
			return nil, nil, ErrScope
		}
		family := "ipv4"
		if blocked.FamilyBits() == 128 {
			family = "ipv6"
		}
		lease := Lease{Mark: blocked.Mark, Mask: blocked.Mask, Table: blocked.Table, LookupPriority: blocked.LookupPriority, TerminalPriority: blocked.TerminalPriority}
		if !checkRules(rules.Rules, lease, family) {
			return nil, nil, ErrGuard
		}
		if slices.ContainsFunc(tables, func(route inventory.LocalRoute) bool { return route.Family == family && route.Table == blocked.Table }) {
			return nil, nil, ErrEgressAvailability
		}
		if peer := blocked.WireGuard; peer != nil {
			probe := WireGuardProbe{Interface: blocked.Interface, PeerDigest: peer.PeerKeyDigest}
			actual, err := readExpectedWireGuard(ctx, probe, *peer)
			if err != nil {
				return nil, nil, err
			}
			if actual.InterfaceID != uint32(iface.IfIndex) || actual.MTU != uint32(iface.MTU) {
				return nil, nil, ErrWireGuardPeer
			}
		}
	}
	for _, source := range program.ManagedSources {
		if !byName[source.Interface].AdminUp {
			return nil, nil, ErrScope
		}
	}
	results := make([]routedPairState, 0, len(program.Routes))
	for _, selection := range program.Routes {
		ingress, egress := byName[selection.Ingress], byName[selection.Egress]
		if !ingress.AdminUp || !egress.AdminUp || !ingress.RunningFlag || !egress.RunningFlag ||
			ingress.IfIndex == egress.IfIndex || ingress.MTU < int(selection.MaxPacketBytes) || egress.MTU < int(selection.MaxPacketBytes) {
			return nil, nil, ErrScope
		}
		lease := Lease{Mark: selection.Mark, Mask: selection.Mask, Table: selection.Table,
			LookupPriority: selection.LookupPriority, TerminalPriority: selection.TerminalPriority}
		family := "ipv4"
		if selection.Source.Is6() {
			family = "ipv6"
		}
		if !checkRules(rules.Rules, lease, family) {
			return nil, nil, ErrGuard
		}
		if selection.Transport != nil && !returnRulesIndependentOfTransport(rules.Rules, family) {
			return nil, nil, ErrReturnPath
		}
		packet := Packet{Source: selection.Source, Destination: selection.Destination, Gateway: selection.Gateway}
		var nativeWireGuard *WireGuardObservation
		if tunnel := selection.WireGuard; tunnel != nil {
			actual := wireGuard[wireGuardObservationKey{selection.Egress, tunnel.Local.PeerKeyDigest}]
			if actual.InterfaceID != uint32(egress.IfIndex) || actual.MTU != uint32(egress.MTU) {
				return nil, nil, ErrWireGuardPeer
			}
			nativeWireGuard = &actual
			lease.WireGuard = &DirectWireGuard{PeerDigest: tunnel.Local.PeerKeyDigest, Endpoint: tunnel.Local.Endpoint,
				MTU: tunnel.Local.MTU, Protocol: tunnel.RouteProtocol}
		}
		readForward := func(packet Packet) (inventory.LocalRoute, bool) {
			in, out := uint32(ingress.IfIndex), uint32(egress.IfIndex)
			if lease.WireGuard != nil && selection.WireGuardPrefix.IsValid() {
				return queryDirectWireGuardPrefix(ctx, lease, packet, in, out, selection.WireGuardPrefix)
			}
			return queryLeasedPath(ctx, lease, packet, in, out)
		}
		forward, ok := readForward(packet)
		if !ok {
			if nativeWireGuard != nil {
				return nil, nil, ErrDirectWireGuardPath
			}
			return nil, nil, ErrPath
		}
		back, ok := queryDirectReturn(ctx, selection.Destination, selection.Source, ingress, egress, returnTable)
		if !ok {
			return nil, nil, ErrReturnPath
		}
		if routeHasBounds(selection) {
			packet.Source, packet.Destination = selection.LastSource(), selection.LastDestination()
			rangeErr := ErrPathRange
			stableRange := stableBIRDRange
			if lease.WireGuard != nil {
				rangeErr, stableRange = ErrWireGuardRange, stableWireGuardRange
			}
			if end, ok := readForward(packet); !ok || !reflect.DeepEqual(end, forward) {
				return nil, nil, fmt.Errorf("%w: ending %s FIB differs", rangeErr, family)
			}
			if !stableRange(tables, selection.Destination, packet.Destination, forward) {
				return nil, nil, fmt.Errorf("%w: %s table contains an incompatible route", rangeErr, family)
			}
			if end, ok := queryDirectReturn(ctx, packet.Destination, packet.Source, ingress, egress, returnTable); !ok ||
				!reflect.DeepEqual(end, back) {
				return nil, nil, fmt.Errorf("%w: ending %s return FIB differs", ErrReturnPath, family)
			}
			if !stableReturnRoute(tables, rules.Rules, selection.Source, packet.Source, back) {
				return nil, nil, fmt.Errorf("%w: %s return table contains an incompatible route", ErrReturnPath, family)
			}
		}
		results = append(results, routedPairState{Ingress: ingress, Egress: egress, Forward: forward, Return: back, WireGuard: nativeWireGuard})
	}
	return results, rules.Rules, nil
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

func returnRulesIndependentOfTransport(rules []inventory.LinuxRuleObservation, family string) bool {
	for _, rule := range rules {
		if rule.Family != family {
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
