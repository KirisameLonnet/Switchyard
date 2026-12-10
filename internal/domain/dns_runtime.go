package domain

import (
	"slices"
	"time"
)

const DNSRuntimeSampleLimit = 32

// DNSRuntimeGroupLimit bounds the groups one resolver report may carry on a
// backend whose native alias batch is smaller than the OpenWrt firewall path.
const DNSRuntimeGroupLimit = 8

type DNSRuntimeState string

const (
	DNSRuntimeObserved    DNSRuntimeState = "observed"
	DNSRuntimeUnavailable DNSRuntimeState = "unavailable"
)

const (
	DNSRuntimeNativeUnverified = "native-runtime-unverified"
	DNSRuntimeBindingMissing   = "native-binding-unavailable"
	DNSRuntimeUnsupported      = "native-capability-unavailable"
)

// DNSRuntimeSample is diagnostic evidence of a complete native table read.
// Members is a bounded sample. This type must not drive policy decisions.
type DNSRuntimeSample struct {
	Family      PathAddressFamily  `json:"family"`
	Expiry      DNSExpiryMode      `json:"expiry"`
	MemberCount uint32             `json:"memberCount"`
	Snapshot    PathSnapshotRef    `json:"snapshot"`
	Members     []DNSAddressMember `json:"members"`
}

type DNSRuntimeObservation struct {
	Resolver   DNSResolverScope   `json:"resolver"`
	Group      DNSGroupVersion    `json:"group"`
	Backend    string             `json:"backend"`
	State      DNSRuntimeState    `json:"state"`
	Reason     string             `json:"reason,omitempty"`
	ObservedAt time.Time          `json:"observedAt"`
	FreshUntil time.Time          `json:"freshUntil,omitzero"`
	Families   []DNSRuntimeSample `json:"families,omitempty"`
}

func DNSRuntimeBackend(origin InventorySourceKind) string {
	switch origin {
	case InventoryOpenWrtNetifd:
		return "openwrt-mosdns"
	case InventoryOPNsenseConfigd:
		return "opnsense-dnsmasq"
	case InventoryLinuxNetlink:
		return "linux-dnsmasq"
	default:
		return ""
	}
}

func validDNSRuntimeEntries(entries []DNSRuntimeObservation) bool {
	// An OpenWrt resolver may publish MaxOpenWrtDNSGroups groups, so a complete
	// report of a fully loaded resolver must still validate. Every other
	// backend keeps the smaller native alias bound.
	byBackend := map[string]int{}
	for _, entry := range entries {
		byBackend[entry.Backend]++
	}
	if byBackend["openwrt-mosdns"] > MaxOpenWrtDNSGroups {
		return false
	}
	if len(entries)-byBackend["openwrt-mosdns"] > DNSRuntimeGroupLimit {
		return false
	}
	type identity struct {
		resolver string
		group    DNSGroupVersion
	}
	seen := map[identity]bool{}
	for _, entry := range entries {
		key := identity{entry.Resolver.ResolverID, entry.Group}
		if seen[key] || !validDNSRuntimeEntry(entry) {
			return false
		}
		seen[key] = true
	}
	return true
}

func validDNSRuntimeEntry(entry DNSRuntimeObservation) bool {
	r, g := entry.Resolver, entry.Group
	scope := InventoryObservationScope{NodeRecoveryScope: r.Node, IngressPointID: r.IngressPointID}
	if !scope.Valid() || !inventoryID(r.ResolverID) || r.Generation == 0 || g.TenantID != scope.TenantID || !inventoryID(g.LibraryID) ||
		!inventoryID(g.GroupID) || g.Revision == 0 || !inventoryDigest(g.Digest) || entry.ObservedAt.IsZero() ||
		!slices.Contains([]string{"openwrt-mosdns", "opnsense-dnsmasq", "linux-dnsmasq"}, entry.Backend) {
		return false
	}
	switch entry.State {
	case DNSRuntimeUnavailable:
		return len(entry.Families) == 0 && entry.FreshUntil.IsZero() && slices.Contains([]string{DNSRuntimeBindingMissing, DNSRuntimeNativeUnverified, DNSRuntimeUnsupported}, entry.Reason)
	case DNSRuntimeObserved:
		if entry.Reason != "" || !entry.ObservedAt.Before(entry.FreshUntil) || entry.FreshUntil.Sub(entry.ObservedAt) > time.Minute ||
			len(entry.Families) != 2 || entry.Families[0].Family != PathIPv4 || entry.Families[1].Family != PathIPv6 {
			return false
		}
		for _, sample := range entry.Families {
			if !sample.valid(entry.ObservedAt, entry.Backend) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func (s DNSRuntimeSample) valid(stamp time.Time, backend string) bool {
	if !inventoryID(s.Snapshot.SourceID) || !inventoryID(s.Snapshot.Version) || !inventoryDigest(s.Snapshot.Digest) ||
		s.MemberCount > 65536 || len(s.Members) != min(int(s.MemberCount), DNSRuntimeSampleLimit) ||
		backend == "opnsense-dnsmasq" && s.Expiry != DNSExpiryIdle || backend != "opnsense-dnsmasq" && s.Expiry != DNSExpiryFixed {
		return false
	}
	for i, member := range s.Members {
		a := member.Address
		if !a.IsValid() || a.Zone() != "" || a.Is4In6() || a.IsUnspecified() || a.IsMulticast() || (s.Family == PathIPv4) != a.Is4() ||
			member.Query != "" || s.Expiry == DNSExpiryIdle && !member.ExpiresAt.IsZero() ||
			!member.ExpiresAt.IsZero() && !member.ExpiresAt.After(stamp) || i > 0 && s.Members[i-1].Address.Compare(a) >= 0 {
			return false
		}
	}
	return true
}

func (o InventoryObservation) validDNSRuntime() bool {
	stamp := o.Time()
	for _, entry := range o.Snapshot.DNSRuntime {
		if entry.Resolver.Node != o.Scope.NodeRecoveryScope || entry.Resolver.IngressPointID != o.Scope.IngressPointID ||
			entry.Backend != DNSRuntimeBackend(o.Source.Kind) || entry.ObservedAt.After(stamp) || stamp.Sub(entry.ObservedAt) > time.Minute {
			return false
		}
	}
	return true
}
