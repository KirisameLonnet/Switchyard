//go:build freebsd

package opnsense

import (
	"context"
	"net/netip"
	"slices"

	"switchyard/internal/domain"
)

func readInventoryEgress(ctx context.Context, gateways []domain.InventoryEgressPath) []domain.InventoryEgressPath {
	var result []domain.InventoryEgressPath
	for _, family := range []string{"ipv4", "ipv6"} {
		ipv6 := family == "ipv6"
		before, err := readFIB0Table(ctx, ipv6)
		if err != nil {
			continue
		}
		type candidate struct {
			path     domain.InventoryEgressPath
			target   netip.Addr
			selected fibRoute
		}
		var candidates []candidate
		for _, path := range gateways {
			if path.Family != family {
				continue
			}
			target, err := netip.ParseAddr(path.Gateway)
			if err != nil {
				continue
			}
			if target.Is6() && target.IsLinkLocalUnicast() {
				target = target.WithZone(path.NativeDevice)
			}
			selected, err := lookupFIB0Route(ctx, target)
			if err == nil && selected.device == path.NativeDevice && selected.prefix.Bits() > 0 && !selected.gateway.IsValid() &&
				matchFIBTable(before, target, selected) {
				candidates = append(candidates, candidate{path: path, target: target, selected: selected})
			}
		}
		after, err := readFIB0Table(ctx, ipv6)
		if err != nil {
			continue
		}
		selected, known := observedInventoryDefault(before, family)
		current, ok := observedInventoryDefault(after, family)
		if known && ok && domain.CompareInventoryEgressPaths(selected, current) == 0 {
			result = append(result, current)
		}
		for _, candidate := range candidates {
			if matchFIBTable(after, candidate.target, candidate.selected) {
				result = append(result, candidate.path)
			}
		}
	}
	slices.SortFunc(result, domain.CompareInventoryEgressPaths)
	return slices.CompactFunc(result, func(left, right domain.InventoryEgressPath) bool {
		return domain.CompareInventoryEgressPaths(left, right) == 0
	})
}
