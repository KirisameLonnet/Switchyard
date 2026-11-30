package domain

import (
	"net/netip"
	"slices"
)

const LinuxBlockScopeVersion = "switchyard.linux-block-scope.v1"

// Scope is an explicit destination ownership boundary, not a claim that any
// destination is reachable. Internal and management prefixes retain their
// existing native policy through a return to the calling chain.
type LinuxBlockScope struct {
	SchemaVersion          string         `json:"schemaVersion"`
	InternetDestinations   []netip.Prefix `json:"internetDestinations"`
	InternalDestinations   []netip.Prefix `json:"internalDestinations"`
	ManagementDestinations []netip.Prefix `json:"managementDestinations"`
}

func (s LinuxBlockScope) Valid() bool {
	return s.SchemaVersion == LinuxBlockScopeVersion && bindingPrefixes(s.InternetDestinations, true) && bindingPrefixes(s.InternalDestinations, false) && bindingPrefixes(s.ManagementDestinations, false)
}

func (s LinuxBlockScope) Canonical() (LinuxBlockScope, error) {
	if !s.Valid() {
		return LinuxBlockScope{}, ErrRoleBinding
	}
	canonical := func(in []netip.Prefix) []netip.Prefix {
		out := append([]netip.Prefix{}, in...)
		slices.SortFunc(out, func(a, b netip.Prefix) int {
			if n := a.Addr().Compare(b.Addr()); n != 0 {
				return n
			}
			return a.Bits() - b.Bits()
		})
		return out
	}
	s.InternetDestinations = canonical(s.InternetDestinations)
	s.InternalDestinations = canonical(s.InternalDestinations)
	s.ManagementDestinations = canonical(s.ManagementDestinations)
	return s, nil
}
