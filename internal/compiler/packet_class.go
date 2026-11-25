package compiler

import (
	"net/netip"
	"slices"

	"switchyard/internal/domain"
)

var mappedIPv6 = netip.MustParsePrefix("::ffff:0:0/96")

func validPacketClass(class PacketClass, family domain.PathAddressFamily) bool {
	if !validAddressClass(class.Source, family) || !validAddressClass(class.Destination, family) ||
		len(class.Protocols) == 0 || len(class.Protocols) > 256 {
		return false
	}
	for i, protocol := range class.Protocols {
		if protocol > 255 || i > 0 && class.Protocols[i-1] >= protocol || hasPorts(uint8(protocol)) != (class.Ports != nil) {
			return false
		}
	}
	return class.Ports == nil || class.Ports.First <= class.Ports.Last
}

func validAddressClass(bounds AddressClass, family domain.PathAddressFamily) bool {
	if !pathFamilyAddress(bounds.First, family) || !pathFamilyAddress(bounds.Last, family) || bounds.First.Compare(bounds.Last) > 0 {
		return false
	}
	return family != domain.PathIPv6 || !withinClass(bounds, mappedIPv6.Addr())
}

func withinClass(class AddressClass, address netip.Addr) bool {
	return class.First.Compare(address) <= 0 && class.Last.Compare(address) >= 0
}

func prefixCovers(prefix netip.Prefix, bounds AddressClass) bool {
	return prefix.Contains(bounds.First) && prefix.Contains(bounds.Last)
}

func classCovers(outer, inner PacketClass) bool {
	return withinClass(outer.Source, inner.Source.First) && withinClass(outer.Source, inner.Source.Last) &&
		withinClass(outer.Destination, inner.Destination.First) && withinClass(outer.Destination, inner.Destination.Last) &&
		(outer.Ports == nil || inner.Ports != nil && outer.Ports.First <= inner.Ports.First && outer.Ports.Last >= inner.Ports.Last) &&
		!slices.ContainsFunc(inner.Protocols, func(protocol uint16) bool { _, found := slices.BinarySearch(outer.Protocols, protocol); return !found })
}

func classOverlaps(a, b PacketClass) bool {
	return a.Source.First.Compare(b.Source.Last) <= 0 && b.Source.First.Compare(a.Source.Last) <= 0 &&
		a.Destination.First.Compare(b.Destination.Last) <= 0 && b.Destination.First.Compare(a.Destination.Last) <= 0 &&
		(a.Ports == nil || b.Ports == nil || a.Ports.First <= b.Ports.Last && b.Ports.First <= a.Ports.Last) &&
		slices.ContainsFunc(a.Protocols, func(protocol uint16) bool { _, found := slices.BinarySearch(b.Protocols, protocol); return found })
}

// coveredByRegions subtracts only matching observations. After each
// subtraction the remaining pieces are disjoint. Cap work and reject a class
// whose complete coverage cannot be established within that budget.
func coveredByRegions(packets PacketClass, regions []PacketClass) bool {
	if slices.ContainsFunc(regions, func(region PacketClass) bool { return classCovers(region, packets) }) {
		return true
	}
	const workLimit = 32768
	uncovered := []PacketClass{packets}
	work := 0
	for _, region := range regions {
		work += len(uncovered)
		if work > workLimit || len(uncovered) > maxPathClassRegions {
			return false
		}
		var remaining []PacketClass
		for _, candidate := range uncovered {
			if !classOverlaps(candidate, region) {
				remaining = append(remaining, candidate)
				continue
			}
			remaining = subtractRegion(remaining, candidate, region)
		}
		uncovered = remaining
		if len(uncovered) == 0 {
			return true
		}
	}
	return false
}

// subtractRegion emits slices around the overlap one dimension at a time,
// then omits the remaining intersection.
func subtractRegion(result []PacketClass, packets, region PacketClass) []PacketClass {
	result = subtractAddressSlices(result, &packets, &packets.Source, region.Source)
	result = subtractAddressSlices(result, &packets, &packets.Destination, region.Destination)
	covered, uncovered := make([]uint16, 0, len(packets.Protocols)), make([]uint16, 0, len(packets.Protocols))
	for _, protocol := range packets.Protocols {
		if _, found := slices.BinarySearch(region.Protocols, protocol); found {
			covered = append(covered, protocol)
		} else {
			uncovered = append(uncovered, protocol)
		}
	}
	if len(uncovered) != 0 {
		other := packets
		other.Protocols = uncovered
		result = append(result, other)
	}
	packets.Protocols = covered
	if packets.Ports != nil {
		if packets.Ports.First < region.Ports.First {
			other := packets
			other.Ports = &domain.PortRange{First: packets.Ports.First, Last: region.Ports.First - 1}
			result = append(result, other)
		}
		if packets.Ports.Last > region.Ports.Last {
			packets.Ports = &domain.PortRange{First: region.Ports.Last + 1, Last: packets.Ports.Last}
			result = append(result, packets)
		}
	}
	return result
}

func subtractAddressSlices(result []PacketClass, packets *PacketClass, bounds *AddressClass, observed AddressClass) []PacketClass {
	original := *bounds
	if original.First.Compare(observed.First) < 0 {
		bounds.Last = observed.First.Prev()
		result = append(result, *packets)
		bounds.First, bounds.Last = observed.First, original.Last
	}
	if original.Last.Compare(observed.Last) > 0 {
		first := bounds.First
		bounds.First = observed.Last.Next()
		result = append(result, *packets)
		bounds.First, bounds.Last = first, observed.Last
	}
	return result
}
