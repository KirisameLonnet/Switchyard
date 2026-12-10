//go:build linux

package linuxroute

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"reflect"
	"runtime"

	"golang.org/x/sys/unix"
	"switchyard/internal/domain"
	"switchyard/internal/inventory"
)

type netifdPolicyState struct {
	Rules      []inventory.LinuxRuleObservation
	Forward    []inventory.LocalRoute
	Reply      []inventory.LocalRoute
	Interfaces []inventory.LocalInterfaceObservation
}

// InspectNetifdPolicy verifies all compiled classes in two coherent snapshots.
// Declarations are independently checked by the OpenWrt adapter. This avoids
// repeating whole-node observation for every client/destination interval.
func InspectNetifdPolicy(ctx context.Context, program domain.LinuxRoutedProgram, device, inode uint64, replyPrefixes []netip.Prefix) (string, error) {
	if ctx == nil || len(program.Routes) != len(replyPrefixes) || !program.GuardNextHop {
		return "", ErrScope
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if !routeNamespaceMatches(device, inode) {
		return "", ErrScope
	}
	var state netifdPolicyState
	err := inventory.ObserveStableLocalRouting(ctx, func() error {
		first, err := inspectNetifdPolicySnapshot(ctx, program, device, inode, replyPrefixes)
		if err != nil {
			return err
		}
		second, err := inspectNetifdPolicySnapshot(ctx, program, device, inode, replyPrefixes)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(first, second) {
			return ErrDrift
		}
		state = second
		return nil
	})
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(state)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func inspectNetifdPolicySnapshot(ctx context.Context, program domain.LinuxRoutedProgram, device, inode uint64, prefixes []netip.Prefix) (netifdPolicyState, error) {
	var empty netifdPolicyState
	interfaces, err := inventory.ObserveLocalInterfaces(ctx)
	if err != nil {
		return empty, ErrScope
	}
	byName := map[string]inventory.LocalInterfaceObservation{}
	for _, iface := range interfaces {
		byName[iface.Name] = iface
	}
	rules, err := inventory.ObserveLocalRules(ctx)
	if err != nil {
		return empty, ErrGuard
	}
	tables, err := inventory.ObserveLocalRoutes(ctx)
	if err != nil {
		return empty, ErrNetifdPath
	}
	state := netifdPolicyState{Rules: rules.Rules, Interfaces: interfaces, Forward: []inventory.LocalRoute{}, Reply: []inventory.LocalRoute{}}
	for i, route := range program.Routes {
		if route.SourceLast.IsValid() || route.WireGuard != nil || route.DeviceRoute && !pointToPointDevice(route.Egress) {
			return empty, ErrScope
		}
		in, out := byName[route.Ingress], byName[route.Egress]
		if !in.AdminUp || !out.AdminUp || !in.RunningFlag || !out.RunningFlag || in.IfIndex <= 0 || out.IfIndex <= 0 || in.IfIndex == out.IfIndex || in.MTU < int(route.MaxPacketBytes) || out.MTU < int(route.MaxPacketBytes) {
			return empty, ErrScope
		}
		lease := Lease{Device: device, Inode: inode, Ingress: route.Ingress, Egress: route.Egress, Mark: route.Mark, Mask: route.Mask, Table: route.Table, LookupPriority: route.LookupPriority, TerminalPriority: route.TerminalPriority,
			Packets: []Packet{{Source: route.Source, Destination: route.Destination, Gateway: route.Gateway, DeviceRoute: route.DeviceRoute}}}
		family := "ipv4"
		if route.Source.Is6() {
			family = "ipv6"
		}
		if !validLease(lease) || !checkRules(rules.Rules, lease, family) {
			return empty, ErrGuard
		}
		packet := lease.Packets[0]
		forward, ok := queryGatewayDefault(ctx, lease, packet, uint32(in.IfIndex), uint32(out.IfIndex), unix.RTPROT_STATIC)
		if !ok || !stableGatewayRange(tables.Routes, route.Destination, route.LastDestination(), forward, unix.RTPROT_STATIC) {
			return empty, ErrNetifdPath
		}
		packet.Destination = route.LastDestination()
		end, ok := queryGatewayDefault(ctx, lease, packet, uint32(in.IfIndex), uint32(out.IfIndex), unix.RTPROT_STATIC)
		if !ok || !reflect.DeepEqual(forward, end) {
			return empty, ErrNetifdPath
		}
		relevant, known := returnRulesForClass(rules.Rules, family, route.Destination, route.LastDestination(), route.Source, route.Source)
		if !known || !returnRulesIndependentOfTransport(relevant, family, out.Name) {
			return empty, ErrReturnPath
		}
		reply, ok := queryDirectReturn(ctx, route.Destination, route.Source, in, out, unix.RT_TABLE_MAIN)
		if !ok || reply.Destination != prefixes[i] || !stableReturnRoute(tables.Routes, relevant, route.Source, route.Source, reply) {
			return empty, ErrReturnPath
		}
		lastReply, ok := queryDirectReturn(ctx, route.LastDestination(), route.Source, in, out, unix.RT_TABLE_MAIN)
		if !ok || !reflect.DeepEqual(reply, lastReply) {
			return empty, ErrReturnPath
		}
		state.Forward = append(state.Forward, forward)
		state.Reply = append(state.Reply, reply)
	}
	return state, nil
}
