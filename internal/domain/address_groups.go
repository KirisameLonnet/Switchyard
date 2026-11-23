package domain

import "net/netip"

// AddressGroupRef identifies an address group within a tenant.
type AddressGroupRef struct {
	TenantID string
	GroupID  string
}

// AddressGroupMember is exactly one CIDR prefix or a reference to another
// address group. ID is stable and unique within its containing group.
type AddressGroupMember struct {
	ID     string
	Prefix netip.Prefix
	Group  *AddressGroupRef
}

type AddressGroup struct {
	TenantID string
	ID       string
	Members  []AddressGroupMember
}

// AddressGroupStep identifies a member traversed when expanding a group.
type AddressGroupStep struct {
	GroupID  string
	MemberID string
}

// AddressGroupSource retains the full path from a requested group to a CIDR.
type AddressGroupSource struct {
	TenantID string
	Path     []AddressGroupStep
}

// ResolvedAddress retains every source path that produced the canonical CIDR.
type ResolvedAddress struct {
	Prefix  netip.Prefix
	Sources []AddressGroupSource
}
