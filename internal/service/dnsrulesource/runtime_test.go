package dnsrulesource

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

func TestDNSRuntimeProjectionRequiresFreshExactObservation(t *testing.T) {
	stamp := time.Date(2026, time.December, 2, 12, 0, 0, 0, time.UTC)
	group := domain.DNSGroupVersion{TenantID: "tenant", LibraryID: "library", GroupID: "group", Revision: 17, Digest: strings.Repeat("a", 64)}
	signed := &domain.SignedInventoryObservation{Observation: domain.InventoryObservation{Snapshot: domain.InventorySnapshot{
		DNSRuntime: []domain.DNSRuntimeObservation{{
			Resolver: domain.DNSResolverScope{ResolverID: "resolver-a"}, Group: group, Backend: "openwrt-mosdns",
			State: domain.DNSRuntimeObserved, ObservedAt: stamp, FreshUntil: stamp.Add(30 * time.Second),
			Families: []domain.DNSRuntimeSample{{
				Family: domain.PathIPv4, Expiry: domain.DNSExpiryFixed, MemberCount: 65,
				Members: []domain.DNSAddressMember{{Address: netip.MustParseAddr("192.0.2.17"), ExpiresAt: stamp.Add(7 * time.Second)}},
			}},
		}},
	}}}
	fresh := domain.InventoryObservationView{Freshness: domain.InventoryFresh, LastObservation: signed}
	out := &v1.DnsRuntimeDiagnostic{Name: "test.example", NameMatch: "included"}
	projectDNSRuntime(out, fresh, group, "", stamp)
	if out.State != "observed" || out.ResolverId != "resolver-a" || len(out.AddressFamilies) != 1 ||
		!out.AddressFamilies[0].SampleTruncated || out.AddressFamilies[0].MemberCount != 65 ||
		out.AddressFamilies[0].Members[0].ExpiresAt != stamp.Add(7*time.Second).Format(time.RFC3339Nano) || out.NameMatch != "included" {
		t.Fatalf("unexpected observed view: %v", out)
	}

	for _, view := range []domain.InventoryObservationView{fresh, {Freshness: domain.InventoryStale, LastObservation: signed}} {
		out = &v1.DnsRuntimeDiagnostic{}
		projectDNSRuntime(out, view, group, "resolver-a", stamp.Add(30*time.Second))
		if out.State != "stale" || out.Reason != "observation-expired" || len(out.AddressFamilies) != 0 {
			t.Fatalf("stale read exposed membership: %v", out)
		}
	}
	oldGroup := group
	oldGroup.Revision--
	out = &v1.DnsRuntimeDiagnostic{}
	projectDNSRuntime(out, fresh, oldGroup, "", stamp)
	if out.State != "unavailable" || out.Reason != "group-not-reported" || len(out.AddressFamilies) != 0 {
		t.Fatalf("old revision received live membership: %v", out)
	}

	other := signed.Observation.Snapshot.DNSRuntime[0]
	other.Resolver.ResolverID = "resolver-b"
	signed.Observation.Snapshot.DNSRuntime = append(signed.Observation.Snapshot.DNSRuntime, other)
	out = &v1.DnsRuntimeDiagnostic{}
	projectDNSRuntime(out, fresh, group, "", stamp)
	if out.State != "unavailable" || out.Reason != "resolver-selection-required" || len(out.AddressFamilies) != 0 {
		t.Fatalf("resolver selection was ambiguous: %v", out)
	}
}

func TestDNSResolverCatalogueGroupsByResolverAndRetainsStaleness(t *testing.T) {
	stamp := time.Date(2026, time.December, 2, 12, 0, 0, 0, time.UTC)
	entry := func(id string, state domain.DNSRuntimeState, observed, fresh time.Time) domain.DNSRuntimeObservation {
		return domain.DNSRuntimeObservation{Resolver: domain.DNSResolverScope{ResolverID: id}, Backend: "linux-dnsmasq",
			State: state, ObservedAt: observed, FreshUntil: fresh}
	}
	signed := &domain.SignedInventoryObservation{Observation: domain.InventoryObservation{Snapshot: domain.InventorySnapshot{
		DNSRuntime: []domain.DNSRuntimeObservation{
			entry("office-b", domain.DNSRuntimeObserved, stamp.Add(-50*time.Second), stamp.Add(-20*time.Second)),
			entry("office-a", domain.DNSRuntimeObserved, stamp, stamp.Add(20*time.Second)),
			entry("office-a", domain.DNSRuntimeUnavailable, stamp.Add(time.Second), time.Time{}),
		},
	}}}
	view := domain.InventoryObservationView{Freshness: domain.InventoryFresh, LastObservation: signed}
	got := projectDNSResolvers(view, stamp.Add(5*time.Second))
	if got.State != "reported" || len(got.Items) != 2 || got.Items[0].ResolverId != "office-a" || got.Items[0].State != "observed" ||
		got.Items[1].ResolverId != "office-b" || got.Items[1].State != "stale" || got.Items[1].Reason != "observation-expired" {
		t.Fatalf("unexpected resolver catalogue: %v", got)
	}
	view.Freshness = domain.InventoryStale
	got = projectDNSResolvers(view, stamp.Add(5*time.Second))
	if got.State != "stale" || len(got.Items) != 2 || got.Items[0].State != "stale" {
		t.Fatalf("stale inventory represented an observed resolver: %v", got)
	}
}
