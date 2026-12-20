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

type NetifdReply struct {
	Prefix        netip.Prefix
	Gateway       netip.Addr
	GatewayPrefix netip.Prefix
	SampleSource  netip.Addr
}

// NetifdOwnedSink identifies a product-owned DNS class sink interface and its
// fwmark RPDB lookup rule so digest comparisons remain stable when the sink is
// created or refreshed. Security checks always inspect unfiltered observations.
type NetifdOwnedSink struct {
	Device   string
	Table    uint32
	Priority uint32
}

type netifdPolicyState struct {
	Rules         []inventory.LinuxRuleObservation
	Forward       []inventory.LocalRoute
	Reply         []inventory.LocalRoute
	ReplyGateways []inventory.LocalRoute `json:",omitempty"`
	Interfaces    []inventory.LocalInterfaceObservation
}

// InspectNetifdPolicy verifies all compiled classes in two coherent snapshots.
// Declarations are independently checked by the OpenWrt adapter. This avoids
// repeating whole-node observation for every client/destination interval.
func InspectNetifdPolicy(ctx context.Context, program domain.LinuxRoutedProgram, device, inode uint64, replyPrefixes []netip.Prefix) (string, error) {
	replies := make([]NetifdReply, len(replyPrefixes))
	for i, prefix := range replyPrefixes {
		replies[i] = NetifdReply{Prefix: prefix}
	}
	return InspectNetifdPolicyReplies(ctx, program, device, inode, replies)
}

// InspectNetifdPolicyReplies verifies compiled OpenWrt classes, including CIDR
// sources and optional via-gateway return paths, in two coherent snapshots.
func InspectNetifdPolicyReplies(ctx context.Context, program domain.LinuxRoutedProgram, device, inode uint64, replies []NetifdReply) (string, error) {
	return InspectNetifdPolicyRepliesWithSinks(ctx, program, device, inode, replies, nil)
}

// InspectNetifdPolicyRepliesWithSinks verifies compiled OpenWrt classes against
// the unfiltered kernel interfaces and RPDB rules, excluding only declared
// product-owned sink interfaces and matching IPv4 fwmark lookup rules from the
// hashed digest.
func InspectNetifdPolicyRepliesWithSinks(ctx context.Context, program domain.LinuxRoutedProgram, device, inode uint64, replies []NetifdReply, ownedSinks []NetifdOwnedSink) (string, error) {
	if ctx == nil || len(program.Routes) != len(replies) || !program.GuardNextHop {
		return "", ErrScope
	}
	for i, reply := range replies {
		if reply.Gateway.IsValid() != reply.GatewayPrefix.IsValid() {
			return "", ErrReturnPath
		}
		if reply.Gateway.IsValid() {
			if reply.Gateway.Is4In6() || reply.Gateway.Zone() != "" || reply.Gateway.BitLen() != program.Routes[i].Source.BitLen() ||
				!reply.GatewayPrefix.IsValid() || reply.GatewayPrefix != reply.GatewayPrefix.Masked() ||
				reply.GatewayPrefix.Bits() == 0 || !reply.GatewayPrefix.Contains(reply.Gateway) {
				return "", ErrReturnPath
			}
		}
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if !routeNamespaceMatches(device, inode) {
		return "", ErrScope
	}
	var state netifdPolicyState
	err := inventory.ObserveStableLocalRouting(ctx, func() error {
		first, err := inspectNetifdPolicySnapshot(ctx, program, device, inode, replies, ownedSinks)
		if err != nil {
			return err
		}
		second, err := inspectNetifdPolicySnapshot(ctx, program, device, inode, replies, ownedSinks)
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

func inspectNetifdPolicySnapshot(ctx context.Context, program domain.LinuxRoutedProgram, device, inode uint64, replies []NetifdReply, ownedSinks []NetifdOwnedSink) (netifdPolicyState, error) {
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
	hashedInterfaces, hashedRules := filterNetifdPolicyStateForSinks(interfaces, rules.Rules, ownedSinks)
	state := netifdPolicyState{Rules: hashedRules, Interfaces: hashedInterfaces, Forward: []inventory.LocalRoute{}, Reply: []inventory.LocalRoute{}}
	for i, route := range program.Routes {
		replySpec := replies[i]
		if route.WireGuard != nil || route.DeviceRoute && !pointToPointDevice(route.Egress) {
			return empty, ErrScope
		}
		sampleSource := route.Source
		if route.SourceLast.IsValid() {
			if !domain.ValidLinuxUnicastRange(route.Source, route.SourceLast) ||
				!replySpec.SampleSource.IsValid() || replySpec.SampleSource.BitLen() != route.Source.BitLen() ||
				route.Source.Compare(replySpec.SampleSource) > 0 || replySpec.SampleSource.Compare(route.LastSource()) > 0 {
				return empty, ErrScope
			}
			sampleSource = replySpec.SampleSource
		} else if replySpec.SampleSource.IsValid() && replySpec.SampleSource != route.Source {
			return empty, ErrScope
		}
		in, out := byName[route.Ingress], byName[route.Egress]
		if !in.AdminUp || !out.AdminUp || !in.RunningFlag || !out.RunningFlag || in.IfIndex <= 0 || out.IfIndex <= 0 || in.IfIndex == out.IfIndex || in.MTU < int(route.MaxPacketBytes) || out.MTU < int(route.MaxPacketBytes) {
			return empty, ErrScope
		}
		lease := Lease{Device: device, Inode: inode, Ingress: route.Ingress, Egress: route.Egress, Mark: route.Mark, Mask: route.Mask, Table: route.Table, LookupPriority: route.LookupPriority, TerminalPriority: route.TerminalPriority,
			Packets: []Packet{{Source: sampleSource, Destination: route.Destination, Gateway: route.Gateway, DeviceRoute: route.DeviceRoute}}}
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
		relevant, known := returnRulesForClass(rules.Rules, family, route.Destination, route.LastDestination(), route.Source, route.LastSource())
		if !known || !returnRulesIndependentOfTransport(relevant, family, out.Name) {
			return empty, ErrReturnPath
		}
		reply, ok := queryStagedReturn(ctx, route.Destination, sampleSource, in, out, unix.RT_TABLE_MAIN, replySpec.Gateway)
		if !ok || reply.Destination != replySpec.Prefix || !reply.Destination.Contains(route.Source) || !reply.Destination.Contains(route.LastSource()) {
			return empty, ErrReturnPath
		}
		returnRoutes := tables.Routes
		if route.SourceLast.IsValid() && !replySpec.Gateway.IsValid() {
			returnRoutes = excludeIngressLocalRoutes(tables.Routes, uint32(in.IfIndex))
		}
		if !stableReturnRoute(returnRoutes, relevant, route.Source, route.LastSource(), reply) {
			return empty, ErrReturnPath
		}
		lastReply, ok := queryStagedReturn(ctx, route.LastDestination(), sampleSource, in, out, unix.RT_TABLE_MAIN, replySpec.Gateway)
		if !ok || !reflect.DeepEqual(reply, lastReply) {
			return empty, ErrReturnPath
		}
		if replySpec.Gateway.IsValid() {
			adjacent, ok := exactTransitGateway(tables.Routes, reply, replySpec.Gateway, replySpec.GatewayPrefix)
			if !ok {
				return empty, ErrReturnPath
			}
			state.ReplyGateways = append(state.ReplyGateways, adjacent)
		}
		state.Forward = append(state.Forward, forward)
		state.Reply = append(state.Reply, reply)
	}
	return state, nil
}

// excludeIngressLocalRoutes drops RT_TABLE_LOCAL entries bound to the managed
// ingress interface itself (e.g. the router's own LAN address and subnet
// broadcast) so a directly connected CIDR LAN can prove its return route while
// still rejecting local entries on any other interface and all competing routes.
func excludeIngressLocalRoutes(routes []inventory.LocalRoute, ingressIfIndex uint32) []inventory.LocalRoute {
	filtered := make([]inventory.LocalRoute, 0, len(routes))
	for _, route := range routes {
		if route.Table == unix.RT_TABLE_LOCAL && route.OutputIfIndex == ingressIfIndex {
			continue
		}
		filtered = append(filtered, route)
	}
	return filtered
}

func filterNetifdPolicyStateForSinks(interfaces []inventory.LocalInterfaceObservation, rules []inventory.LinuxRuleObservation, ownedSinks []NetifdOwnedSink) ([]inventory.LocalInterfaceObservation, []inventory.LinuxRuleObservation) {
	if len(ownedSinks) == 0 {
		return interfaces, rules
	}
	filteredInterfaces := make([]inventory.LocalInterfaceObservation, 0, len(interfaces))
	for _, iface := range interfaces {
		if isOwnedSinkInterface(iface.Name, ownedSinks) {
			continue
		}
		filteredInterfaces = append(filteredInterfaces, iface)
	}
	filteredRules := make([]inventory.LinuxRuleObservation, 0, len(rules))
	for _, rule := range rules {
		if isOwnedSinkRule(rule, ownedSinks) {
			continue
		}
		filteredRules = append(filteredRules, rule)
	}
	return filteredInterfaces, filteredRules
}

func isOwnedSinkInterface(name string, ownedSinks []NetifdOwnedSink) bool {
	for _, sink := range ownedSinks {
		if sink.Device != "" && name == sink.Device {
			return true
		}
	}
	return false
}

func isOwnedSinkRule(rule inventory.LinuxRuleObservation, ownedSinks []NetifdOwnedSink) bool {
	if rule.Family != "ipv4" || rule.Action != "lookup" ||
		rule.Priority == nil || rule.Table == nil ||
		rule.MarkValue == nil || rule.MarkMask == nil ||
		*rule.MarkValue == 0 || *rule.MarkMask == 0 {
		return false
	}
	for _, sink := range ownedSinks {
		if sink.Table != 0 && *rule.Priority == sink.Priority && *rule.Table == sink.Table {
			return true
		}
	}
	return false
}
