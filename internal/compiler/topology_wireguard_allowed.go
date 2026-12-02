package compiler

import (
	"net/netip"

	"switchyard/internal/domain"
)

type wireGuardPrefixNode struct {
	owner    string
	conflict bool
	children [2]*wireGuardPrefixNode
}

// WireGuard uses the longest matching AllowedIPs prefix to authenticate the
// source and select the destination peer. Conflicting equal prefixes prove
// neither owner; a more specific unambiguous prefix can still prove its range.
func effectiveWireGuardAllowedIPs(peers []domain.InventoryWireGuardPeer, eligible map[string]wireGuardTopologyEndpoint, family domain.PathAddressFamily) (map[string][]netip.Prefix, error) {
	var root wireGuardPrefixNode
	for _, peer := range peers {
		for _, prefix := range peer.AllowedIPs {
			if !pathFamilyPrefix(prefix, family) {
				continue
			}
			node := &root
			bits := prefix.Addr().AsSlice()
			for depth := range prefix.Bits() {
				child := &node.children[(bits[depth/8]>>(7-depth%8))&1]
				if *child == nil {
					*child = &wireGuardPrefixNode{}
				}
				node = *child
			}
			if node.owner != "" && node.owner != peer.PublicKeyDigest {
				node.conflict = true
			}
			node.owner = peer.PublicKeyDigest
		}
	}
	start := netip.IPv4Unspecified()
	if family == domain.PathIPv6 {
		start = netip.IPv6Unspecified()
	}
	out := map[string][]netip.Prefix{}
	total := 0
	var walk func(*wireGuardPrefixNode, netip.Prefix, string) error
	walk = func(node *wireGuardPrefixNode, prefix netip.Prefix, inherited string) error {
		if node != nil {
			switch {
			case node.conflict:
				inherited = ""
			case node.owner != "":
				inherited = node.owner
			}
		}
		if node == nil || node.children[0] == nil && node.children[1] == nil {
			if _, selected := eligible[inherited]; selected {
				if len(out[inherited]) == domain.MaxInventoryWireGuardPrefixes || total == maxTopologySearchWork {
					return ErrTopologySearchLimit
				}
				out[inherited] = append(out[inherited], prefix)
				total++
			}
			return nil
		}
		low := netip.PrefixFrom(prefix.Addr(), prefix.Bits()+1)
		high := netip.PrefixFrom(domain.LastPrefixAddress(low).Next(), low.Bits())
		if err := walk(node.children[0], low, inherited); err != nil {
			return err
		}
		return walk(node.children[1], high, inherited)
	}
	if err := walk(&root, netip.PrefixFrom(start, 0), ""); err != nil {
		return nil, err
	}
	return out, nil
}
