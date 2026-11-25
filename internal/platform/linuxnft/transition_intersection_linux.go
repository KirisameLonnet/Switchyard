//go:build linux

package linuxnft

import (
	"encoding/json"
	"math"
	"net/netip"
	"reflect"

	"switchyard/internal/domain"
)

const maxTransitionPasses = 2048

type routedAddressInterval struct {
	first, last netip.Addr
}

type routedPass struct {
	selector, path      string
	source, destination routedAddressInterval
	transport           *domain.LinuxRoutedTransport
	length              uint32
}

func readRoutedPass(expr []map[string]any) (routedPass, bool) {
	var result routedPass
	if (len(expr) != 8 && len(expr) != 9) || !reflect.DeepEqual(expr[len(expr)-1], map[string]any{"return": nil}) {
		return result, false
	}
	normalizeRouteRule(expr)
	length, numeric := nativeRoutedNumber(routedMatchOperand(expr[3]))
	if !numeric || length == 0 || !reflect.DeepEqual(expr[3], map[string]any{"match": map[string]any{
		"op": "<=", "left": map[string]any{"meta": map[string]any{"key": "length"}}, "right": float64(length),
	}}) {
		return result, false
	}
	source, sourceOK := readRoutedAddressMatch(expr[1], "saddr")
	destination, destinationOK := readRoutedAddressMatch(expr[2], "daddr")
	if !sourceOK || !destinationOK || source.first.BitLen() != destination.first.BitLen() {
		return result, false
	}
	var transport *domain.LinuxRoutedTransport
	if len(expr) == 9 {
		var ok bool
		transport, ok = readRoutedTransportMatch(expr[4])
		if !ok {
			return result, false
		}
	}
	// Common packets can only retain the same native interface, mark and
	// next hop. Normalize those selectors separately from varying intervals.
	path := append([]map[string]any{expr[0]}, expr[len(expr)-4:]...)
	pathJSON, pathErr := json.Marshal(path)
	selectors := append(append([]map[string]any{}, expr[:3]...), expr[4:]...)
	selectorJSON, selectorErr := json.Marshal(selectors)
	return routedPass{selector: string(selectorJSON), path: string(pathJSON), source: source, destination: destination,
		transport: transport, length: uint32(length)}, pathErr == nil && selectorErr == nil
}

func routedMatchOperand(expr map[string]any) any {
	match, _ := expr["match"].(map[string]any)
	return match["right"]
}

func readRoutedAddressMatch(expr map[string]any, field string) (routedAddressInterval, bool) {
	raw := routedMatchOperand(expr)
	first, last := raw, raw
	if values, ok := routedNativeRange(raw); ok {
		first, last = values[0], values[1]
	}
	read := func(value any) netip.Addr {
		text, _ := value.(string)
		address, _ := netip.ParseAddr(text)
		return address
	}
	interval := routedAddressInterval{first: read(first), last: read(last)}
	if !interval.first.IsGlobalUnicast() || interval.first.Is4In6() || interval.first.Zone() != "" ||
		(interval.first != interval.last && !domain.ValidLinuxUnicastRange(interval.first, interval.last)) {
		return routedAddressInterval{}, false
	}
	family := "ip"
	if interval.first.Is6() {
		family = "ip6"
	}
	left := map[string]any{"payload": map[string]any{"protocol": family, "field": field}}
	return interval, reflect.DeepEqual(expr, nftEquality(left, raw))
}

func readRoutedTransportMatch(expr map[string]any) (*domain.LinuxRoutedTransport, bool) {
	raw := routedMatchOperand(expr)
	first, last := raw, raw
	if values, ok := routedNativeRange(raw); ok {
		first, last = values[0], values[1]
	}
	low, lowOK := nativeRoutedNumber(first)
	high, highOK := nativeRoutedNumber(last)
	if !lowOK || !highOK || low > high {
		return nil, false
	}
	for _, protocol := range []struct {
		name   string
		number uint8
	}{{"tcp", 6}, {"udp", 17}} {
		left := map[string]any{"payload": map[string]any{"protocol": protocol.name, "field": "dport"}}
		if reflect.DeepEqual(expr, nftEquality(left, raw)) {
			return &domain.LinuxRoutedTransport{Protocol: protocol.number, First: low, Last: high}, true
		}
	}
	return nil, false
}

func routedNativeRange(raw any) ([]any, bool) {
	object, _ := raw.(map[string]any)
	values, _ := object["range"].([]any)
	return values, len(object) == 1 && len(values) == 2
}

func nativeRoutedNumber(raw any) (uint16, bool) {
	value, ok := raw.(float64)
	if !ok || value < 0 || value > 65535 || math.Trunc(value) != value {
		return 0, false
	}
	return uint16(value), true
}

func intersectRoutedPass(route domain.LinuxRouteSelection, old routedPass) (domain.LinuxRouteSelection, bool) {
	var sourceMatches, destinationMatches bool
	route.Source, route.SourceLast, sourceMatches = intersectRoutedAddresses(route.Source, route.LastSource(), old.source)
	route.Destination, route.DestinationLast, destinationMatches = intersectRoutedAddresses(route.Destination, route.LastDestination(), old.destination)
	if !sourceMatches || !destinationMatches {
		return route, false
	}
	switch {
	case route.Transport == nil:
		route.Transport = old.transport
	case old.transport != nil:
		a, b := route.Transport, old.transport
		low, high := max(a.First, b.First), min(a.Last, b.Last)
		if a.Protocol != b.Protocol || low > high {
			return route, false
		}
		route.Transport = &domain.LinuxRoutedTransport{Protocol: a.Protocol, First: low, Last: high}
	}
	route.MaxPacketBytes = min(route.MaxPacketBytes, old.length)
	return route, true
}

func intersectRoutedAddresses(first, last netip.Addr, other routedAddressInterval) (netip.Addr, netip.Addr, bool) {
	if first.BitLen() != other.first.BitLen() {
		return netip.Addr{}, netip.Addr{}, false
	}
	if first.Compare(other.first) < 0 {
		first = other.first
	}
	if last.Compare(other.last) > 0 {
		last = other.last
	}
	order := first.Compare(last)
	if order == 0 {
		last = netip.Addr{}
	}
	return first, last, order <= 0
}
