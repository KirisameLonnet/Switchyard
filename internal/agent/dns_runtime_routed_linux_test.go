//go:build linux

package agent

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"switchyard/internal/domain"
)

func TestInstalledLinuxDNSRuntimeUsesManifestVersions(t *testing.T) {
	now := time.Date(2026, time.December, 2, 16, 0, 0, 0, time.UTC)
	resolver := domain.DNSResolverScope{Node: domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "node", NamespaceID: "root"},
		IngressPointID: "lan", ResolverID: "resolver", Generation: 4}
	active := domain.DNSGroupVersion{TenantID: "tenant", LibraryID: "library", GroupID: "group", Revision: 3, Digest: strings.Repeat("a", 64)}
	old := active
	old.Revision, old.Digest = 2, strings.Repeat("b", 64)
	manifest := domain.LinuxStagedDNSPlan{Scope: resolver, Groups: []domain.DNSDomainGroup{{Version: active}}}
	set := func(group domain.DNSGroupVersion, family domain.PathAddressFamily, address string) domain.DNSAddressSet {
		return domain.DNSAddressSet{Key: domain.DNSAddressSetKey{Resolver: resolver, Group: group, Family: family},
			Expiry: domain.DNSExpiryFixed, Sequence: 1, Complete: true,
			Snapshot:   domain.PathSnapshotRef{SourceID: "snapshot", Version: "rev-1", Digest: strings.Repeat("c", 64)},
			ObservedAt: now.Add(-time.Second), FreshUntil: now.Add(20 * time.Second),
			Members: []domain.DNSAddressMember{{Address: netip.MustParseAddr(address), ExpiresAt: now.Add(10 * time.Second)}}}
	}
	sets := []domain.DNSAddressSet{set(old, domain.PathIPv4, "192.0.2.1"), set(active, domain.PathIPv6, "2001:db8::1")}
	observed := projectInstalledLinuxDNSRuntime(manifest, sets, now)
	if len(observed) != 1 || observed[0].Group != active || observed[0].State != domain.DNSRuntimeUnavailable || len(observed[0].Families) != 0 {
		t.Fatalf("mixed versions became an accepted resolver observation: %+v", observed)
	}
	sets = append(sets, set(active, domain.PathIPv4, "192.0.2.2"))
	observed = projectInstalledLinuxDNSRuntime(manifest, sets, now)
	if len(observed) != 1 || observed[0].Group != active || observed[0].State != domain.DNSRuntimeObserved ||
		len(observed[0].Families) != 2 || observed[0].Families[0].Members[0].Address.String() != "192.0.2.2" {
		t.Fatalf("manifest did not select its own observed version: %+v", observed)
	}
}
