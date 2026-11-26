package opnsense

import (
	"context"
	"net/netip"

	"switchyard/internal/domain"
)

// ObserveReturnRoute reads the selected FIB-0 entry and any attached gateway
// twice. It does not change the native table.
func ObserveReturnRoute(ctx context.Context, target netip.Addr) (domain.OPNsenseReturnRoute, error) {
	if ctx == nil || !target.IsValid() || target.Is4In6() ||
		!(target.IsGlobalUnicast() || target.Is6() && target.IsLinkLocalUnicast() && validGateway(target.Zone())) ||
		target.Zone() != "" && !target.IsLinkLocalUnicast() {
		return domain.OPNsenseReturnRoute{}, ErrReturnRoute
	}
	read := func() (domain.OPNsenseReturnRoute, error) {
		selected, err := lookupFIB0Route(ctx, target)
		if err != nil {
			return domain.OPNsenseReturnRoute{}, err
		}
		var neighbor fibRoute
		var nextHop netip.Addr
		if selected.gateway.IsValid() {
			nextHop = selected.gateway
			if nextHop.Is6() && nextHop.IsLinkLocalUnicast() {
				nextHop = nextHop.WithZone(selected.device)
			}
			neighbor, err = lookupFIB0Route(ctx, nextHop)
			if err != nil {
				return domain.OPNsenseReturnRoute{}, err
			}
		}
		table, err := readFIB0Table(ctx, target.Is6())
		if err != nil || !matchFIBTable(table, target, selected) ||
			nextHop.IsValid() && !matchFIBTable(table, nextHop, neighbor) {
			return domain.OPNsenseReturnRoute{}, ErrReturnRoute
		}
		return returnRouteObservation(target, selected, neighbor)
	}
	first, err := read()
	if err != nil {
		return domain.OPNsenseReturnRoute{}, err
	}
	second, err := read()
	if err != nil || second != first {
		return domain.OPNsenseReturnRoute{}, ErrReturnRoute
	}
	return first, nil
}

func readFIB0Table(ctx context.Context, ipv6 bool) ([]fibRouteEntry, error) {
	family := "inet"
	if ipv6 {
		family = "inet6"
	}
	result, err := query(ctx, "/usr/bin/netstat", "--libxo", "json", "-rnW", "-F", "0", "-f", family)
	if err != nil {
		return nil, ErrReturnRoute
	}
	return parseFIBTable(result)
}

func lookupFIB0Route(ctx context.Context, target netip.Addr) (fibRoute, error) {
	family := "-4"
	if target.Is6() {
		family = "-6"
	}
	result, err := query(ctx, "/sbin/route", family, "-n", "get", target.String(), "-fib", "0")
	if err != nil {
		return fibRoute{}, ErrReturnRoute
	}
	return parseFIBRoute(result, target)
}
