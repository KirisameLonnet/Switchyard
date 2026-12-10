package compiler

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"

	"switchyard/internal/domain"
)

// MaxRoutedAddressSetPrefixes bounds the canonical members of every address
// set a single routed program may install. It is also the default per-node
// budget; a capability snapshot may declare a smaller one.
const MaxRoutedAddressSetPrefixes = 65536

// routedAddressSetNamePrefix marks every set owned by a routed program.
const routedAddressSetNamePrefix = "sy_set_"

// canonicalAddressSetPrefixes merges adjacent and overlapping prefixes into
// the minimal ascending prefix cover of the same addresses. A set holds one
// address family; mixed input is rejected instead of being split silently.
func canonicalAddressSetPrefixes(prefixes []netip.Prefix) ([]netip.Prefix, error) {
	if len(prefixes) == 0 {
		return nil, nil
	}
	bits := prefixes[0].Addr().BitLen()
	intervals := make([]domain.LinuxAddressInterval, 0, len(prefixes))
	for _, prefix := range prefixes {
		if !prefix.IsValid() || prefix != prefix.Masked() || !validAddress(prefix.Addr()) || prefix.Addr().BitLen() != bits {
			return nil, fmt.Errorf("address set members must be canonical single-family prefixes")
		}
		intervals = append(intervals, domain.LinuxAddressInterval{First: prefix.Addr(), Last: domain.LastPrefixAddress(prefix)})
	}
	slices.SortFunc(intervals, func(a, b domain.LinuxAddressInterval) int {
		if n := a.First.Compare(b.First); n != 0 {
			return n
		}
		return a.Last.Compare(b.Last)
	})
	merged := make([]domain.LinuxAddressInterval, 0, len(intervals))
	merged = append(merged, intervals[0])
	for _, interval := range intervals[1:] {
		last := &merged[len(merged)-1]
		next := last.Last.Next()
		if !next.IsValid() || interval.First.Compare(next) <= 0 {
			if interval.Last.Compare(last.Last) > 0 {
				last.Last = interval.Last
			}
			continue
		}
		merged = append(merged, interval)
	}
	result := make([]netip.Prefix, 0, len(merged))
	for _, interval := range merged {
		result = append(result, policyRangePrefixes(interval.First, interval.Last)...)
	}
	slices.SortFunc(result, netip.Prefix.Compare)
	return result, nil
}

// LinuxRoutedAddressSetName derives the content-addressed nft set name. Two
// programs with the same members always produce the same name, so a set is
// created once and never rewritten in place.
func LinuxRoutedAddressSetName(prefixes []netip.Prefix) (string, error) {
	canonical, err := canonicalAddressSetPrefixes(prefixes)
	if err != nil || len(canonical) == 0 {
		return "", fmt.Errorf("address set members must be canonical")
	}
	digest := sha256.New()
	digest.Write([]byte("switchyard.routed-address-set.v1\x00"))
	digest.Write([]byte{byte(canonical[0].Addr().BitLen())})
	var raw [4]byte
	for _, prefix := range canonical {
		digest.Write(prefix.Addr().AsSlice())
		binary.BigEndian.PutUint32(raw[:], uint32(prefix.Bits()))
		digest.Write(raw[:])
	}
	return routedAddressSetNamePrefix + hex.EncodeToString(digest.Sum(nil)[:8]), nil
}

// registerRoutedAddressSet canonicalizes the members, enforces the program
// budget and returns the name of the program set that holds them.
func registerRoutedAddressSet(program *domain.LinuxRoutedProgram, prefixes []netip.Prefix, budget int) (string, error) {
	canonical, err := canonicalAddressSetPrefixes(prefixes)
	if err != nil || len(canonical) == 0 {
		return "", hostRouteUnsupported("intent.rules", "an address-class destination set needs canonical unicast members")
	}
	name, err := LinuxRoutedAddressSetName(canonical)
	if err != nil {
		return "", err
	}
	if existing, found := program.AddressSet(name); found {
		if !slices.Equal(existing.Prefixes, canonical) {
			return "", ErrInvalidPlan
		}
		return name, nil
	}
	if budget <= 0 || budget > MaxRoutedAddressSetPrefixes {
		budget = MaxRoutedAddressSetPrefixes
	}
	total := len(canonical)
	for _, set := range program.AddressSets {
		total += len(set.Prefixes)
	}
	if total > budget {
		return "", CompileDiagnostic{Code: "unsupported-capability", Field: "capabilities.nodes",
			Details: "address-set prefix budget exceeded; the node capability declares fewer routed prefixes"}
	}
	program.AddressSets = append(program.AddressSets, domain.LinuxRoutedAddressSet{Name: name, Prefixes: canonical})
	return name, nil
}

// routedAddressSetBudget is the declared per-program prefix budget. Zero or an
// invalid declaration falls back to the product limit.
//
// A declared budget above the product limit is rejected instead of silently
// clamped, so a node cannot believe it planned more prefixes than the product
// supports.
func routedAddressSetBudget(declared uint32) (int, error) {
	if declared == 0 {
		return MaxRoutedAddressSetPrefixes, nil
	}
	if declared > MaxRoutedAddressSetPrefixes {
		return 0, CompileDiagnostic{Code: "unsupported-capability", Field: "capabilities.nodes",
			Details: "address-set prefix budget exceeds the product limit of " + itoa(MaxRoutedAddressSetPrefixes)}
	}
	return int(declared), nil
}

// routedAddressSetCoverage returns the merged intervals a set covers.
func routedAddressSetCoverage(set domain.LinuxRoutedAddressSet) []domain.LinuxAddressInterval {
	intervals := make([]domain.LinuxAddressInterval, 0, len(set.Prefixes))
	for _, prefix := range set.Prefixes {
		intervals = append(intervals, domain.LinuxAddressInterval{First: prefix.Addr(), Last: domain.LastPrefixAddress(prefix)})
	}
	return intervals
}
