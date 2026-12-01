//go:build linux

// Package linuxroute verifies locally leased Linux policy routing resources.
package linuxroute

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"unicode"

	"golang.org/x/sys/unix"

	"switchyard/internal/domain"
	"switchyard/internal/inventory"
)

var (
	ErrScope               = errors.New("route inspection namespace or interface does not match")
	ErrGuard               = errors.New("leased RPDB lookup and terminal rule could not be verified")
	ErrPath                = errors.New("leased BIRD path could not be verified")
	ErrNetifdPath          = errors.New("leased netifd static path could not be verified")
	ErrDrift               = errors.New("Linux policy routing changed during inspection")
	ErrDirectWireGuardPath = errors.New("leased direct WireGuard path could not be verified")
)

type Packet struct {
	Source          netip.Addr       `json:"source"`
	Destination     netip.Addr       `json:"destination"`
	DestinationLast DestinationBound `json:"destinationLast,omitzero"`
	Gateway         netip.Addr       `json:"gateway"`
}

// Lease is loaded from trusted node configuration. One sample from each
// represented address family is checked against the same logical egress.
type Lease struct {
	Device           uint64           `json:"namespaceDevice"`
	Inode            uint64           `json:"namespaceInode"`
	Ingress          string           `json:"ingress"`
	Egress           string           `json:"egress"`
	Mark             uint32           `json:"mark"`
	Mask             uint32           `json:"mask"`
	Table            uint32           `json:"table"`
	LookupPriority   uint32           `json:"lookupPriority"`
	TerminalPriority uint32           `json:"terminalPriority"`
	Packets          []Packet         `json:"packets"`
	WireGuard        *DirectWireGuard `json:"wireGuard,omitempty"`
}

// DirectWireGuard pins the existing tunnel used by a device route.
type DirectWireGuard struct {
	PeerDigest string         `json:"peerPublicKeySha256"`
	Endpoint   netip.AddrPort `json:"endpoint"`
	MTU        uint32         `json:"mtu"`
	Protocol   string         `json:"routeProtocol"`
}

type Observation struct {
	IngressIndex      uint32                `json:"ingressIfIndex"`
	EgressIndex       uint32                `json:"egressIfIndex"`
	Table             uint32                `json:"table"`
	Families          []string              `json:"families"`
	DestinationRanges int                   `json:"verifiedDestinationRanges,omitempty"`
	WireGuard         *WireGuardObservation `json:"wireGuard,omitempty"`
}

// Inspect checks the live selector and terminal rule for each supplied packet,
// then verifies the selected BIRD default or exact direct WireGuard route.
// The bounded observation covers the current namespace.
func Inspect(ctx context.Context, lease Lease) (Observation, error) {
	return inspectGatewayLease(ctx, lease, unix.RTPROT_BIRD)
}

// InspectNetifd verifies a leased static default installed by netifd. The
// caller must independently bind the route to its exact native declarations.
func InspectNetifd(ctx context.Context, lease Lease) (Observation, error) {
	if lease.WireGuard != nil {
		return Observation{}, ErrScope
	}
	return inspectGatewayLease(ctx, lease, unix.RTPROT_STATIC)
}

func inspectGatewayLease(ctx context.Context, lease Lease, protocol uint8) (Observation, error) {
	var empty Observation
	if ctx == nil || !validLease(lease) {
		return empty, ErrScope
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if !routeNamespaceMatches(lease.Device, lease.Inode) {
		return empty, ErrScope
	}
	if lease.WireGuard != nil {
		return inspectDirectWireGuard(ctx, lease)
	}
	if !slices.ContainsFunc(lease.Packets, func(p Packet) bool { return p.DestinationLast.IsValid() }) {
		return inspectRoutedPackets(ctx, lease, false, protocol)
	}
	var observed Observation
	err := inventory.ObserveStableLocalRouting(ctx, func() error {
		var err error
		observed, err = inspectRoutedPackets(ctx, lease, true, protocol)
		return err
	})
	if err != nil {
		if errors.Is(err, inventory.ErrLocalRoutingChanged) {
			return empty, ErrDrift
		}
		return empty, err
	}
	return observed, nil
}

func inspectRoutedPackets(ctx context.Context, lease Lease, wantRanges bool, protocol uint8) (Observation, error) {
	var empty Observation
	interfaces, err := inventory.ObserveLocalInterfaces(ctx)
	if err != nil {
		return empty, ErrScope
	}
	ingress := upInterface(interfaces, lease.Ingress)
	egress := upInterface(interfaces, lease.Egress)
	if ingress == 0 || egress == 0 || ingress == egress {
		return empty, ErrScope
	}
	before, err := inventory.ObserveLocalRules(ctx)
	if err != nil {
		return empty, ErrGuard
	}
	result := Observation{IngressIndex: ingress, EgressIndex: egress, Table: lease.Table}
	routes := make([]inventory.LocalRoute, len(lease.Packets))
	var tables []inventory.LocalRoute
	if wantRanges {
		tableDump, err := inventory.ObserveLocalRoutes(ctx)
		if err != nil {
			return empty, ErrPathRange
		}
		tables = tableDump.Routes
	}
	query := func(packet Packet) (inventory.LocalRoute, bool) {
		if lease.WireGuard != nil {
			return queryLeasedPath(ctx, lease, packet, ingress, egress)
		}
		return queryGatewayDefault(ctx, lease, packet, ingress, egress, protocol)
	}
	for index, packet := range lease.Packets {
		family := "ipv4"
		if packet.Source.Is6() {
			family = "ipv6"
		}
		if !checkRules(before.Rules, lease, family) {
			return empty, ErrGuard
		}
		route, ok := query(packet)
		if !ok {
			if lease.WireGuard != nil {
				return empty, ErrDirectWireGuardPath
			}
			if protocol == unix.RTPROT_STATIC {
				return empty, ErrNetifdPath
			}
			return empty, ErrPath
		}
		if packet.DestinationLast.IsValid() {
			if !stableGatewayRange(tables, packet.Destination, packet.DestinationLast.Addr, route, protocol) {
				if protocol == unix.RTPROT_STATIC {
					return empty, ErrNetifdPath
				}
				return empty, ErrPathRange
			}
			end := packet
			end.Destination = end.DestinationLast.Addr
			if final, ok := query(end); !ok || !reflect.DeepEqual(final, route) {
				if protocol == unix.RTPROT_STATIC {
					return empty, ErrNetifdPath
				}
				return empty, ErrPathRange
			}
			result.DestinationRanges++
		}
		routes[index] = route
		result.Families = append(result.Families, family)
	}
	for index, packet := range lease.Packets {
		route, ok := query(packet)
		if !ok || !reflect.DeepEqual(route, routes[index]) {
			return empty, ErrDrift
		}
	}
	after, err := inventory.ObserveLocalRules(ctx)
	if err != nil || !reflect.DeepEqual(before.Rules, after.Rules) {
		return empty, ErrDrift
	}
	known, err := inventory.ObserveLocalInterfaces(ctx)
	if err != nil || upInterface(known, lease.Ingress) != ingress || upInterface(known, lease.Egress) != egress {
		return empty, ErrDrift
	}
	return result, nil
}

func routeNamespaceMatches(device, inode uint64) bool {
	var ns unix.Stat_t
	return device != 0 && inode != 0 && unix.Stat("/proc/thread-self/ns/net", &ns) == nil &&
		uint64(ns.Dev) == device && ns.Ino == inode
}

func queryBIRDDefault(ctx context.Context, lease Lease, packet Packet, ingress, egress uint32) (inventory.LocalRoute, bool) {
	return queryGatewayDefault(ctx, lease, packet, ingress, egress, unix.RTPROT_BIRD)
}

func queryGatewayDefault(ctx context.Context, lease Lease, packet Packet, ingress, egress uint32, protocol uint8) (inventory.LocalRoute, bool) {
	query := inventory.LocalFIBQuery{Source: packet.Source, Destination: packet.Destination, Mark: lease.Mark,
		IngressIfIndex: ingress, ExpectedTable: lease.Table, ExpectedIfIndex: egress}
	path, err := inventory.QueryLocalFIB(ctx, query)
	return path.Route, err == nil && path.Status == inventory.LocalFIBMatch && path.Route.Protocol == protocol &&
		path.Route.Destination.Bits() == 0 && path.Route.Gateway == packet.Gateway
}

func queryLeasedPath(ctx context.Context, lease Lease, packet Packet, ingress, egress uint32) (inventory.LocalRoute, bool) {
	if lease.WireGuard == nil {
		return queryBIRDDefault(ctx, lease, packet, ingress, egress)
	}
	return queryDirectWireGuardPrefix(ctx, lease, packet, ingress, egress, netip.PrefixFrom(packet.Destination, packet.Destination.BitLen()))
}

func queryDirectWireGuardPrefix(ctx context.Context, lease Lease, packet Packet, ingress, egress uint32, prefix netip.Prefix) (inventory.LocalRoute, bool) {
	query := inventory.LocalFIBQuery{Source: packet.Source, Destination: packet.Destination, Mark: lease.Mark,
		IngressIfIndex: ingress, ExpectedTable: lease.Table, ExpectedIfIndex: egress}
	result, err := inventory.QueryLocalFIB(ctx, query)
	protocol := wireGuardRouteProtocol(lease.WireGuard.Protocol)
	route := result.Route
	return route, err == nil && result.Status == inventory.LocalFIBMatch && protocol != 0 && route.Protocol == protocol &&
		route.Destination == prefix && prefix.Contains(packet.Destination) && !route.Gateway.IsValid()
}

func wireGuardRouteProtocol(name string) uint8 {
	switch name {
	case "bird":
		return unix.RTPROT_BIRD
	case "static":
		return unix.RTPROT_STATIC
	default:
		return 0
	}
}

func inspectDirectWireGuard(ctx context.Context, lease Lease) (Observation, error) {
	var empty Observation
	probe := wireGuardProbeForLease(lease)
	tunnel := lease.WireGuard
	before, err := ObserveWireGuard(ctx, probe)
	if err != nil {
		return empty, err
	}
	if before.Endpoint != tunnel.Endpoint || before.MTU != tunnel.MTU {
		return empty, ErrWireGuardPeer
	}
	result, err := inspectRoutedPackets(ctx, lease, false, unix.RTPROT_BIRD)
	if err != nil {
		return empty, err
	}
	after, err := ObserveWireGuard(ctx, probe)
	if err != nil || !reflect.DeepEqual(before, after) || after.InterfaceID != result.EgressIndex {
		return empty, errors.Join(ErrDrift, err)
	}
	result.WireGuard = &after
	return result, nil
}

func wireGuardProbeForLease(lease Lease) WireGuardProbe {
	probe := WireGuardProbe{Device: lease.Device, Inode: lease.Inode, Interface: lease.Egress, PeerDigest: lease.WireGuard.PeerDigest}
	for _, packet := range lease.Packets {
		probe.Destinations = append(probe.Destinations, netip.PrefixFrom(packet.Destination, packet.Destination.BitLen()))
	}
	return probe
}

func validLease(lease Lease) bool {
	if lease.Device == 0 || lease.Inode == 0 || !validInterfaceName(lease.Ingress) || !validInterfaceName(lease.Egress) ||
		lease.Ingress == lease.Egress || lease.Mark == 0 || lease.Mask == 0 || lease.Mark & ^lease.Mask != 0 ||
		lease.Table == 0 || lease.Table == 253 || lease.Table == 254 || lease.Table == 255 ||
		lease.LookupPriority == 0 || lease.LookupPriority >= lease.TerminalPriority ||
		len(lease.Packets) == 0 || len(lease.Packets) > 2 {
		return false
	}
	seen := map[int]bool{}
	for _, packet := range lease.Packets {
		size := packet.Source.BitLen()
		if seen[size] {
			return false
		}
		seen[size] = true
		addresses := []netip.Addr{packet.Source, packet.Destination}
		if lease.WireGuard == nil {
			addresses = append(addresses, packet.Gateway)
		} else if packet.Gateway.IsValid() || packet.DestinationLast.IsValid() {
			return false
		}
		for _, addr := range addresses {
			if addr.BitLen() != size || !addr.IsGlobalUnicast() || addr.Is4In6() || addr.Zone() != "" {
				return false
			}
		}
		if packet.DestinationLast.IsValid() && !domain.ValidLinuxUnicastRange(packet.Destination, packet.DestinationLast.Addr) {
			return false
		}
	}
	if tunnel := lease.WireGuard; tunnel != nil {
		return tunnel.MTU >= 1280 && validWireGuardProbe(wireGuardProbeForLease(lease)) &&
			validWireGuardEndpoint(tunnel.Endpoint) && wireGuardRouteProtocol(tunnel.Protocol) != 0
	}
	return true
}

func validInterfaceName(name string) bool {
	return len(name) > 0 && len(name) <= 15 && !strings.ContainsFunc(name, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || r == '/' || r == ':'
	})
}

func upInterface(interfaces []inventory.LocalInterfaceObservation, name string) uint32 {
	for _, observed := range interfaces {
		if observed.Name == name && observed.AdminUp {
			return uint32(observed.IfIndex)
		}
	}
	return 0
}

func checkRules(rules []inventory.LinuxRuleObservation, lease Lease, family string) bool {
	var haveLocal, haveLookup, haveTerminal bool
	for _, rule := range rules {
		if rule.Family != family {
			continue
		}
		if rule.Selector == "any" && rule.Action == "lookup" && rule.Table != nil && *rule.Table == unix.RT_TABLE_LOCAL &&
			((rule.Priority == nil && slices.Equal(rule.Diagnostics, []string{"missing-priority"})) ||
				(rule.Priority != nil && *rule.Priority == 0 && !rule.Unsupported)) {
			// Linux omits the priority attribute of its default local lookup.
			// The FIB probe must still select the leased table, not local.
			if haveLocal {
				return false
			}
			haveLocal = true
			continue
		}
		if rule.Priority == nil {
			return false
		}
		priority := *rule.Priority
		if priority > lease.TerminalPriority {
			continue
		}
		if rule.Unsupported {
			return false
		}
		exactMark := rule.Selector == "mark" && rule.MarkValue != nil && rule.MarkMask != nil &&
			*rule.MarkValue == lease.Mark && *rule.MarkMask == lease.Mask
		switch priority {
		case lease.LookupPriority:
			if haveLookup || !exactMark || rule.Action != "lookup" || rule.Table == nil || *rule.Table != lease.Table {
				return false
			}
			haveLookup = true
		case lease.TerminalPriority:
			if haveTerminal || !exactMark || (rule.Action != "unreachable" && rule.Action != "prohibit") {
				return false
			}
			haveTerminal = true
		default:
			if rule.Selector != "mark" || rule.MarkValue == nil || rule.MarkMask == nil ||
				(lease.Mark^*rule.MarkValue)&lease.Mask&*rule.MarkMask == 0 {
				return false
			}
		}
	}
	return haveLookup && haveTerminal
}
