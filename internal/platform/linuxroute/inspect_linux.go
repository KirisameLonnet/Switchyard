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
	ErrScope = errors.New("route inspection namespace or interface does not match")
	ErrGuard = errors.New("leased RPDB lookup and terminal rule could not be verified")
	ErrPath  = errors.New("leased BIRD path could not be verified")
	ErrDrift = errors.New("Linux policy routing changed during inspection")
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
	Device           uint64   `json:"namespaceDevice"`
	Inode            uint64   `json:"namespaceInode"`
	Ingress          string   `json:"ingress"`
	Egress           string   `json:"egress"`
	Mark             uint32   `json:"mark"`
	Mask             uint32   `json:"mask"`
	Table            uint32   `json:"table"`
	LookupPriority   uint32   `json:"lookupPriority"`
	TerminalPriority uint32   `json:"terminalPriority"`
	Packets          []Packet `json:"packets"`
}

type Observation struct {
	IngressIndex      uint32   `json:"ingressIfIndex"`
	EgressIndex       uint32   `json:"egressIfIndex"`
	Table             uint32   `json:"table"`
	Families          []string `json:"families"`
	DestinationRanges int      `json:"verifiedDestinationRanges,omitempty"`
}

// Inspect checks the live rules and selected native default routes for the
// exact supplied packets. The result is a bounded observation of the current
// namespace. Proof of packet classification and native coordination is separate.
func Inspect(ctx context.Context, lease Lease) (Observation, error) {
	var empty Observation
	if ctx == nil || !validLease(lease) {
		return empty, ErrScope
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if !routeNamespaceMatches(lease.Device, lease.Inode) {
		return empty, ErrScope
	}
	if !slices.ContainsFunc(lease.Packets, func(p Packet) bool { return p.DestinationLast.IsValid() }) {
		return inspectRoutedPackets(ctx, lease, false)
	}
	var observed Observation
	err := inventory.ObserveStableLocalRouting(ctx, func() error {
		var err error
		observed, err = inspectRoutedPackets(ctx, lease, true)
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

func inspectRoutedPackets(ctx context.Context, lease Lease, wantRanges bool) (Observation, error) {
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
	for index, packet := range lease.Packets {
		family := "ipv4"
		if packet.Source.Is6() {
			family = "ipv6"
		}
		if !checkRules(before.Rules, lease, family) {
			return empty, ErrGuard
		}
		route, ok := queryBIRDDefault(ctx, lease, packet, ingress, egress)
		if !ok {
			return empty, ErrPath
		}
		if packet.DestinationLast.IsValid() {
			if !stableBIRDRange(tables, packet.Destination, packet.DestinationLast.Addr, route) {
				return empty, ErrPathRange
			}
			end := packet
			end.Destination = end.DestinationLast.Addr
			if final, ok := queryBIRDDefault(ctx, lease, end, ingress, egress); !ok || !reflect.DeepEqual(final, route) {
				return empty, ErrPathRange
			}
			result.DestinationRanges++
		}
		routes[index] = route
		result.Families = append(result.Families, family)
	}
	for index, packet := range lease.Packets {
		route, ok := queryBIRDDefault(ctx, lease, packet, ingress, egress)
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
	query := inventory.LocalFIBQuery{Source: packet.Source, Destination: packet.Destination, Mark: lease.Mark,
		IngressIfIndex: ingress, ExpectedTable: lease.Table, ExpectedIfIndex: egress}
	path, err := inventory.QueryLocalFIB(ctx, query)
	return path.Route, err == nil && path.Status == inventory.LocalFIBMatch && path.Route.Protocol == unix.RTPROT_BIRD &&
		path.Route.Destination.Bits() == 0 && path.Route.Gateway == packet.Gateway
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
		for _, addr := range []netip.Addr{packet.Source, packet.Destination, packet.Gateway} {
			if addr.BitLen() != size || !addr.IsGlobalUnicast() || addr.Is4In6() || addr.Zone() != "" {
				return false
			}
		}
		if packet.DestinationLast.IsValid() && !domain.ValidLinuxDestinationRange(packet.Destination, packet.DestinationLast.Addr) {
			return false
		}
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
