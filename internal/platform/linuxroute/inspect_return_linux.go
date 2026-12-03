//go:build linux

package linuxroute

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"runtime"
	"slices"

	"golang.org/x/sys/unix"

	"switchyard/internal/domain"
	"switchyard/internal/inventory"
)

type returnRouteState struct {
	From inventory.LocalInterfaceObservation
	To   inventory.LocalInterfaceObservation
	FIB  inventory.LocalRoute
}

type returnProgramState struct {
	Routes   []returnRouteState
	Rules    []inventory.LinuxRuleObservation
	Transit  []transitReturnState `json:",omitempty"`
	Gateways []returnGatewayState `json:",omitempty"`
}

type returnGatewayState struct {
	RouteIndex uint32
	FIB        inventory.LocalRoute
}

// InspectReturnProgram proves the compiled unmarked direct or routed reply
// lookups using their reversed source, destination and ingress. It issues no
// changes to policy rules, routes, interfaces or filters.
func InspectReturnProgram(ctx context.Context, program domain.LinuxRoutedProgram, proof domain.LinuxReturnProgram, device, inode uint64) (string, error) {
	if ctx == nil || !proof.Valid(program) {
		return "", ErrReturnPath
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if !routeNamespaceMatches(device, inode) {
		return "", ErrScope
	}

	var observed returnProgramState
	err := inventory.ObserveStableLocalRouting(ctx, func() error {
		before, err := inspectReturnSnapshot(ctx, program, proof)
		if err != nil {
			return err
		}
		observed, err = inspectReturnSnapshot(ctx, program, proof)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(observed, before) {
			return ErrDrift
		}
		return nil
	})
	if errors.Is(err, inventory.ErrLocalRoutingChanged) {
		return "", ErrDrift
	}
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(observed)
	if err != nil {
		return "", ErrReturnPath
	}
	digest := sha256.Sum256(append([]byte("switchyard.linux-route-return-observation.v2\x00"), raw...))
	return hex.EncodeToString(digest[:]), nil
}

func inspectReturnSnapshot(ctx context.Context, program domain.LinuxRoutedProgram, proof domain.LinuxReturnProgram) (returnProgramState, error) {
	interfaces, err := inventory.ObserveLocalInterfaces(ctx)
	if err != nil {
		return returnProgramState{}, ErrScope
	}
	byName := make(map[string]inventory.LocalInterfaceObservation, len(interfaces))
	for _, observation := range interfaces {
		byName[observation.Name] = observation
	}
	rpdb, err := inventory.ObserveLocalRules(ctx)
	if err != nil {
		return returnProgramState{}, ErrGuard
	}
	dump, err := inventory.ObserveLocalRoutes(ctx)
	if err != nil {
		return returnProgramState{}, ErrReturnPath
	}
	result := returnProgramState{Routes: make([]returnRouteState, 0, len(program.Routes)), Rules: rpdb.Rules}
	for i, selection := range program.Routes {
		ingress, egress := byName[selection.Ingress], byName[selection.Egress]
		if !ingress.AdminUp || !egress.AdminUp || !ingress.RunningFlag || !egress.RunningFlag ||
			ingress.IfIndex <= 0 || egress.IfIndex <= 0 || ingress.IfIndex == egress.IfIndex ||
			ingress.MTU < int(selection.MaxPacketBytes) || egress.MTU < int(selection.MaxPacketBytes) {
			return returnProgramState{}, ErrScope
		}
		family := "ipv4"
		if selection.Source.Is6() {
			family = "ipv6"
		}
		relevant, ok := returnRulesForClass(rpdb.Rules, family, selection.Destination, selection.LastDestination(), selection.Source, selection.LastSource())
		if !ok || !returnRulesIndependentOfTransport(relevant, family, egress.Name) {
			return returnProgramState{}, ErrReturnPath
		}
		gateway, via := proof.GatewayForRoute(i)
		first, ok := queryStagedReturn(ctx, selection.Destination, selection.Source, ingress, egress, proof.Table, gateway.Gateway)
		if !ok || first.Destination != proof.Prefixes[i] {
			return returnProgramState{}, ErrReturnPath
		}
		if routeHasBounds(selection) {
			last, ok := queryStagedReturn(ctx, selection.LastDestination(), selection.LastSource(), ingress, egress, proof.Table, gateway.Gateway)
			if !ok || !reflect.DeepEqual(last, first) {
				return returnProgramState{}, ErrReturnPath
			}
		}
		if !stableReturnRoute(dump.Routes, relevant, selection.Source, selection.LastSource(), first) ||
			slices.ContainsFunc(dump.Routes, func(route inventory.LocalRoute) bool {
				return route.Table == unix.RT_TABLE_LOCAL && route.Family == family &&
					prefixIntersectsRange(route.Destination, selection.Source, selection.LastSource())
			}) {
			return returnProgramState{}, ErrReturnPath
		}
		result.Routes = append(result.Routes, returnRouteState{From: egress, To: ingress, FIB: first})
		if via {
			adjacent, ok := exactTransitGateway(dump.Routes, first, gateway.Gateway, gateway.GatewayPrefix)
			if !ok {
				return returnProgramState{}, ErrReturnPath
			}
			result.Gateways = append(result.Gateways, returnGatewayState{gateway.RouteIndex, adjacent})
		}
	}
	for _, path := range proof.Transit {
		from, to := byName[path.State.IngressInterfaceID], byName[path.Selection.OutgoingInterfaceID]
		transit, err := inspectTransitReturn(ctx, proof.Table, path, from, to, rpdb.Rules, dump.Routes)
		if err != nil {
			return returnProgramState{}, err
		}
		result.Transit = append(result.Transit, transit)
	}
	return result, nil
}

// A native source/destination rule outside this exact reply class cannot
// affect its return path. Partial overlap stays unknown; it is never ignored.
func returnRulesForClass(rules []inventory.LinuxRuleObservation, family string, sourceFirst, sourceLast, destinationFirst, destinationLast netip.Addr) ([]inventory.LinuxRuleObservation, bool) {
	relevant := make([]inventory.LinuxRuleObservation, 0, len(rules))
	for _, rule := range rules {
		if rule.Family != family {
			continue
		}
		if rule.SourcePrefix.IsValid() || rule.DestinationPrefix.IsValid() {
			if rule.Unsupported {
				return nil, false
			}
			if rule.SourcePrefix.IsValid() && !prefixIntersectsRange(rule.SourcePrefix, sourceFirst, sourceLast) ||
				rule.DestinationPrefix.IsValid() && !prefixIntersectsRange(rule.DestinationPrefix, destinationFirst, destinationLast) {
				continue
			}
			if rule.SourcePrefix.IsValid() && (!rule.SourcePrefix.Contains(sourceFirst) || !rule.SourcePrefix.Contains(sourceLast)) ||
				rule.DestinationPrefix.IsValid() && (!rule.DestinationPrefix.Contains(destinationFirst) || !rule.DestinationPrefix.Contains(destinationLast)) {
				return nil, false
			}
			if rule.Selector == "address" {
				rule.Selector = "any"
			} else if rule.Selector == "composite" {
				rule.Selector = "mark"
			}
		}
		relevant = append(relevant, rule)
	}
	return relevant, true
}

// The optional gateway is an explicit frozen selection, never a fallback
// after the original direct-return proof fails.
func queryStagedReturn(ctx context.Context, remote, origin netip.Addr, ingress, egress inventory.LocalInterfaceObservation,
	table uint32, gateway netip.Addr,
) (inventory.LocalRoute, bool) {
	if !gateway.IsValid() {
		return queryDirectReturn(ctx, remote, origin, ingress, egress, table)
	}
	back, err := inventory.QueryLocalFIB(ctx, inventory.LocalFIBQuery{Source: remote, Destination: origin, IngressIfIndex: uint32(egress.IfIndex),
		ExpectedIfIndex: uint32(ingress.IfIndex), ExpectedTable: table})
	return back.Route, err == nil && back.Status == inventory.LocalFIBMatch && back.Route.Gateway == gateway && back.Route.Destination.Contains(origin)
}
