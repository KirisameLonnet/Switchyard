package main

import (
	"fmt"
	"net/netip"
	"slices"
)

// This file generates the synthetic rule-source prefix lists the replica
// verification installs. The data is not a real subscription: every list is
// built from non-adjacent /24 prefixes in space that no real exit owns, so
// canonicalisation never merges members and the member counts stay exact.

// listSpec is one ordered rule: a name, a member list, and the exit it routes to.
type listSpec struct {
	Name     string
	Prefixes []netip.Prefix
	// Exit is the egress key ("chn", "steam", "apple", "default") the rule uses.
	Exit string
}

// version is "a", "b" or "c". C removes the ak rule (a structure change). B changes members of chnroutes and steam and leaves
// apple, ak and stun untouched, so a replacement both installs new content
// addressed sets and keeps the unchanged ones.
type listSizes struct {
	Chn, Steam, Apple, AK, Stun int
}

// fullSizes is the full-scale replica: about 8.6k chnroutes prefixes plus the
// four smaller lists, 9.9k prefixes in total.
var fullSizes = listSizes{Chn: 8600, Steam: 300, Apple: 600, AK: 280, Stun: 260}

func net24(first, second, third int) netip.Prefix {
	return netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(first), byte(second), byte(third), 0}), 24)
}

// series returns count non-adjacent /24 prefixes under one first octet,
// starting at index offset. Index i maps to second octet i/128 and third octet
// (i%128)*2, so neighbours are always one /24 apart and never merge.
func series(first, offset, count int) []netip.Prefix {
	out := make([]netip.Prefix, 0, count)
	for i := offset; i < offset+count; i++ {
		out = append(out, net24(first, i/128, (i%128)*2))
	}
	return out
}

// buildLists returns the ordered rule lists for one version. The order is the
// policy's first-match order: the four specific lists, then chnroutes. The
// probe address 11.0.0.9 belongs to both steam and chnroutes, so a correct
// first match sends it to the steam exit.
func buildLists(version string, s listSizes) ([]listSpec, error) {
	if version != "a" && version != "b" && version != "c" {
		return nil, fmt.Errorf("unknown list version %q", version)
	}
	const changed = 100
	chn := series(11, 0, s.Chn)
	steam := append(series(13, 0, s.Steam), net24(11, 0, 0))
	if version == "b" {
		// B replaces the tail of chnroutes and of steam with other space.
		chn = append(series(11, 0, max(s.Chn-changed, 1)), series(12, 0, changed)...)
		steam = append(series(13, 0, max(s.Steam-20, 1)), series(17, 0, 20)...)
		steam = append(steam, net24(11, 0, 0))
	}
	lists := []listSpec{
		{Name: "steam", Prefixes: steam, Exit: "steam"},
		{Name: "apple", Prefixes: series(14, 0, s.Apple), Exit: "apple"},
		{Name: "ak", Prefixes: series(15, 0, s.AK), Exit: "steam"},
		{Name: "stun", Prefixes: series(16, 0, s.Stun), Exit: "apple"},
		{Name: "chnroutes", Prefixes: chn, Exit: "chn"},
	}
	if version == "c" {
		// C changes the rule structure: the ak rule is gone (its prefixes fall
		// to the default, which leaves through the same exit as ak did).
		lists = slices.DeleteFunc(lists, func(l listSpec) bool { return l.Name == "ak" })
	}
	return lists, nil
}

// probeTarget is one destination with the exit identity the policy must pick.
type probeTarget struct {
	Name     string `json:"name"`
	Address  string `json:"address"`
	Expected string `json:"expected"`
}

// exitIdentity names the echo identity each egress key reaches.
var exitIdentity = map[string]string{
	"chn": "tun0-warp", "steam": "tun1-us", "apple": "tun4-claude", "default": "tun5-de",
}

func probeTargets() []probeTarget {
	return []probeTarget{
		{"chnroutes", "11.0.2.9", exitIdentity["chn"]},
		{"steam-overlaps-chnroutes", "11.0.0.9", exitIdentity["steam"]},
		{"steam", "13.0.0.9", exitIdentity["steam"]},
		{"apple", "14.0.0.9", exitIdentity["apple"]},
		{"ak", "15.0.0.9", exitIdentity["steam"]},
		{"stun", "16.0.0.9", exitIdentity["apple"]},
		{"default", "203.0.113.9", exitIdentity["default"]},
	}
}
