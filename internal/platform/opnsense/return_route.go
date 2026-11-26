package opnsense

import (
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"

	"switchyard/internal/domain"
)

var ErrReturnRoute = errors.New("OPNsense FIB-0 return route could not be verified")

// ValidGatewayReturnRoutes binds each optional routed return to the source
// and ingress device of the corresponding leased rule.
func ValidGatewayReturnRoutes(rules []domain.OPNsenseRuleEvidence, returns []domain.OPNsenseReturnRoute) bool {
	if len(returns) == 0 {
		return true
	}
	if len(returns) != len(rules) {
		return false
	}
	for i, route := range returns {
		rule := rules[i].Rule
		if !route.Valid() || route.Destination != rule.Source || route.Device != rule.Device {
			return false
		}
	}
	return true
}

type fibRoute struct {
	device  string
	prefix  netip.Prefix
	gateway netip.Addr
}

type fibRouteEntry struct {
	Destination string          `json:"destination"`
	Gateway     string          `json:"gateway"`
	Flags       string          `json:"flags"`
	Device      string          `json:"interface-name"`
	Group       json.RawMessage `json:"nhg-kidx"`
}

func parseFIBTable(output string) ([]fibRouteEntry, error) {
	var snapshot struct {
		Statistics struct {
			Routes struct {
				Table struct {
					Families []struct {
						Entries []fibRouteEntry `json:"rt-entry"`
					} `json:"rt-family"`
				} `json:"route-table"`
			} `json:"route-information"`
		} `json:"statistics"`
	}
	if json.Unmarshal([]byte(output), &snapshot) != nil {
		return nil, ErrReturnRoute
	}
	families := snapshot.Statistics.Routes.Table.Families
	if len(families) != 1 || len(families[0].Entries) == 0 {
		return nil, ErrReturnRoute
	}
	return families[0].Entries, nil
}

// A host lookup can select one member of an ECMP group. Require a single
// longest-prefix entry in the corresponding native table dump as well.
func matchFIBTable(table []fibRouteEntry, target netip.Addr, selected fibRoute) bool {
	var match fibRouteEntry
	bits, count := -1, 0
	for _, entry := range table {
		prefix, zone, err := entry.prefix(target.Is6())
		if err != nil {
			return false
		}
		if !prefix.Contains(target.WithZone("")) || target.Zone() != "" && target.Zone() != zone ||
			prefix.Bits() < bits {
			continue
		}
		if prefix.Bits() > bits {
			bits, count = prefix.Bits(), 0
		}
		count++
		match = entry
	}
	if count != 1 || bits != selected.prefix.Bits() || match.Device != selected.device || len(match.Group) != 0 ||
		!strings.ContainsRune(match.Flags, 'U') || strings.ContainsAny(match.Flags, "BR") {
		return false
	}
	if !selected.gateway.IsValid() {
		return !strings.ContainsRune(match.Flags, 'G')
	}
	gateway, err := routeAddress(match.Gateway, match.Device)
	return err == nil && gateway == selected.gateway && strings.ContainsRune(match.Flags, 'G')
}

func (entry fibRouteEntry) prefix(ipv6 bool) (netip.Prefix, string, error) {
	if entry.Destination == "default" {
		if ipv6 {
			return netip.PrefixFrom(netip.IPv6Unspecified(), 0), entry.Device, nil
		}
		return netip.PrefixFrom(netip.IPv4Unspecified(), 0), entry.Device, nil
	}
	address, length, containsLength := strings.Cut(entry.Destination, "/")
	ip, err := netip.ParseAddr(address)
	if err != nil || ip.Is6() != ipv6 || ip.Is4In6() {
		return netip.Prefix{}, "", ErrReturnRoute
	}
	zone := ip.Zone()
	if zone != "" && (!validGateway(zone) || !ip.IsLinkLocalUnicast() && !ip.IsMulticast()) {
		return netip.Prefix{}, "", ErrReturnRoute
	}
	if zone == "" {
		zone = entry.Device
	}
	ip = ip.WithZone("")
	if !containsLength {
		return netip.PrefixFrom(ip, ip.BitLen()), zone, nil
	}
	prefix, err := netip.ParsePrefix(ip.String() + "/" + length)
	if err != nil || prefix != prefix.Masked() {
		return netip.Prefix{}, "", ErrReturnRoute
	}
	return prefix, zone, nil
}

func parseFIBRoute(output string, target netip.Addr) (fibRoute, error) {
	var empty fibRoute
	fields := make(map[string]string)
	for line := range strings.SplitSeq(output, "\n") {
		key, value, present := strings.Cut(strings.TrimSpace(line), ":")
		if !present {
			continue
		}
		if _, duplicate := fields[key]; duplicate {
			return empty, ErrReturnRoute
		}
		fields[key] = strings.TrimSpace(value)
	}
	device := fields["interface"]
	destination, err := routeAddress(fields["route to"], device)
	if err != nil || destination != target.WithZone("") || (target.Zone() != "" && target.Zone() != device) ||
		fields["fib"] != "0" || !validGateway(device) {
		return empty, ErrReturnRoute
	}
	flagText := fields["flags"]
	flags := strings.Split(strings.TrimSuffix(strings.TrimPrefix(flagText, "<"), ">"), ",")
	if !strings.HasPrefix(flagText, "<") || !strings.HasSuffix(flagText, ">") || !slices.Contains(flags, "UP") ||
		slices.Contains(flags, "BLACKHOLE") || slices.Contains(flags, "REJECT") || slices.Contains(flags, "LOCAL") ||
		slices.Contains(flags, "MULTIPATH") {
		return empty, ErrReturnRoute
	}
	network, err := routeAddress(fields["destination"], device)
	if err != nil || network.BitLen() != destination.BitLen() {
		return empty, ErrReturnRoute
	}
	bits := network.BitLen()
	if mask, present := fields["mask"]; present {
		addr, err := netip.ParseAddr(mask)
		if err != nil || addr.Zone() != "" || addr.BitLen() != bits {
			return empty, ErrReturnRoute
		}
		ones, size := net.IPMask(addr.AsSlice()).Size()
		if size != bits {
			return empty, ErrReturnRoute
		}
		bits = ones
	} else if !slices.Contains(flags, "HOST") {
		return empty, ErrReturnRoute
	}
	prefix := netip.PrefixFrom(network, bits)
	if prefix != prefix.Masked() || !prefix.Contains(destination) {
		return empty, ErrReturnRoute
	}
	var gateway netip.Addr
	if slices.Contains(flags, "GATEWAY") {
		gateway, err = routeAddress(fields["gateway"], device)
		if err != nil || gateway.BitLen() != destination.BitLen() {
			return empty, ErrReturnRoute
		}
	} else if fields["gateway"] != "" {
		return empty, ErrReturnRoute
	}
	return fibRoute{device, prefix, gateway}, nil
}

func routeAddress(value, device string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(value)
	if err != nil || addr.Is4In6() || addr.Zone() != "" && (!addr.IsLinkLocalUnicast() || addr.Zone() != device) {
		return netip.Addr{}, ErrReturnRoute
	}
	return addr.WithZone(""), nil
}

func returnRouteObservation(target netip.Addr, selected, neighbor fibRoute) (domain.OPNsenseReturnRoute, error) {
	result := domain.OPNsenseReturnRoute{
		SchemaVersion: domain.OPNsenseReturnRouteSchema, Destination: target.WithZone(""), Device: selected.device,
		Prefix: selected.prefix, Gateway: selected.gateway, GatewayPrefix: neighbor.prefix,
	}
	if selected.gateway.IsValid() && (neighbor.device != selected.device || neighbor.gateway.IsValid()) || !result.Valid() {
		return domain.OPNsenseReturnRoute{}, ErrReturnRoute
	}
	return result, nil
}
