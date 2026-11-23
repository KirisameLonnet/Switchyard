package domain

import "net/netip"

// GroupedPolicy is one tenant's policy before address group expansion.
// Group references in each field are ORed with that field's direct prefixes.
type GroupedPolicy struct {
	TenantID string
	Rules    []GroupedPolicyRule
	Default  *Action
}

type GroupedPolicyRule struct {
	Rule              Rule
	SourceGroups      []AddressGroupRef
	DestinationGroups []AddressGroupRef
}

// PolicyAddressSource records both direct and group origins of a canonical
// prefix. DirectPrefixes retains distinct original, potentially unmasked
// prefixes. Direct prefixes have no object IDs in the input model.
// GroupSources includes every distinct expansion path.
type PolicyAddressSource struct {
	Prefix         netip.Prefix
	Direct         bool
	DirectPrefixes []netip.Prefix
	GroupSources   []AddressGroupSource
}

type RuleAddressSources struct {
	RuleID       string
	Order        int64
	Sources      []PolicyAddressSource
	Destinations []PolicyAddressSource
}

// ResolvedPolicy contains an evaluable policy and address provenance; it does
// not represent a validated path or an installable plan.
type ResolvedPolicy struct {
	TenantID       string
	Policy         Policy
	AddressSources []RuleAddressSources
}
