package compiler

import (
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func linuxScope() domain.LinuxResourceScope {
	return domain.LinuxResourceScope{NodeID: "node", NetworkNamespaceID: "namespace"}
}

func linuxEvidence() domain.LinuxResourceEvidence {
	return domain.LinuxResourceEvidence{Scope: linuxScope(), SourceID: "snapshot", Version: "v1", Digest: strings.Repeat("a", 64), Verified: true, Complete: true, Fresh: true}
}

func linuxFixture(value domain.LinuxResourceValue) domain.LinuxResourcePreflightInput {
	claim := domain.LinuxResourceClaim{TenantID: "tenant", Scope: linuxScope(), LeaseID: "requested", Value: value}
	return domain.LinuxResourcePreflightInput{
		Claim: claim, LeaseEvidence: linuxEvidence(), ObservationEvidence: linuxEvidence(), Consistent: true,
		Leases: []domain.LinuxResourceLease{{TenantID: claim.TenantID, Scope: claim.Scope, LeaseID: claim.LeaseID, Value: value}},
	}
}

func TestLinuxMarkMasksIncludeCrossFamilyAndOwnerProvenance(t *testing.T) {
	claim := domain.LinuxResourceValue{Kind: domain.LinuxMarkMask, Family: domain.LinuxAllFamilies, Mask: 0x0f}
	in := linuxFixture(claim)
	in.Observed = []domain.LinuxObservedResource{
		{Scope: linuxScope(), SourceID: "own-z", SourceVisible: true, Owner: domain.LinuxOwnerLease, TenantID: "tenant", LeaseID: "requested", Value: domain.LinuxResourceValue{Kind: domain.LinuxMarkMask, Family: domain.LinuxIPv6, Mask: 0x08}},
		{Scope: linuxScope(), SourceID: "own-a", SourceVisible: true, Owner: domain.LinuxOwnerLease, TenantID: "tenant", LeaseID: "requested", Value: domain.LinuxResourceValue{Kind: domain.LinuxMarkMask, Family: domain.LinuxIPv4, Mask: 0x01}},
		{Scope: linuxScope(), SourceID: "other-nonoverlap", Owner: domain.LinuxOwnerThirdParty, Value: domain.LinuxResourceValue{Kind: domain.LinuxMarkMask, Family: domain.LinuxIPv4, Mask: 0xf0}},
	}
	got, err := PreflightLinuxResource(in)
	if err != nil || got.Status != domain.LinuxResourceNoObservedConflict || len(got.Diagnostics) != 0 || !reflect.DeepEqual(got.MatchedObservationSources, []string{"own-a", "own-z"}) {
		t.Fatalf("unexpected preflight: %#v, %v", got, err)
	}
	in.Observed = append(in.Observed, domain.LinuxObservedResource{
		Scope: linuxScope(), SourceID: "private-writer", Owner: domain.LinuxOwnerThirdParty,
		Value: domain.LinuxResourceValue{Kind: domain.LinuxMarkMask, Family: domain.LinuxIPv6, Mask: 0x0c},
	})
	got, err = PreflightLinuxResource(in)
	if err != nil || got.Status != domain.LinuxResourceConflict || !reflect.DeepEqual(got.Diagnostics, []domain.LinuxResourceDiagnostic{{Code: "competing-observation"}}) || strings.Contains(fmt.Sprint(got), "private-writer") {
		t.Fatalf("cross-family overlap not redacted: %#v, %v", got, err)
	}
}

func TestLinuxLeaseAndObservationConflictsAreScopedAndRedacted(t *testing.T) {
	value := domain.LinuxResourceValue{Kind: domain.LinuxRouteTable, Family: domain.LinuxIPv4, Number: 500}
	in := linuxFixture(value)
	in.Leases = append(in.Leases,
		domain.LinuxResourceLease{TenantID: "tenant", Scope: linuxScope(), LeaseID: "own-z", Value: value, SourceVisible: true},
		domain.LinuxResourceLease{TenantID: "private-tenant", Scope: linuxScope(), LeaseID: "private-lease", Value: value, SourceVisible: true},
		domain.LinuxResourceLease{TenantID: "tenant", Scope: linuxScope(), LeaseID: "own-a", Value: value, SourceVisible: true},
		domain.LinuxResourceLease{TenantID: "other-family", Scope: linuxScope(), LeaseID: "v6", Value: domain.LinuxResourceValue{Kind: domain.LinuxRouteTable, Family: domain.LinuxIPv6, Number: 500}},
	)
	in.Observed = []domain.LinuxObservedResource{
		{Scope: linuxScope(), SourceID: "private-rule", SourceVisible: true, Owner: domain.LinuxOwnerLease, TenantID: "private-tenant", LeaseID: "private-lease", Value: value},
		{Scope: linuxScope(), SourceID: "private-third-party", SourceVisible: true, Owner: domain.LinuxOwnerThirdParty, Value: value},
		{Scope: linuxScope(), SourceID: "own-observation", SourceVisible: true, Owner: domain.LinuxOwnerLease, TenantID: "tenant", LeaseID: "different", Value: value},
		{Scope: linuxScope(), SourceID: "unidentified-source", SourceVisible: true, Owner: domain.LinuxOwnerUnknown, Value: value},
	}
	want := []domain.LinuxResourceDiagnostic{
		{Code: "competing-lease"}, {Code: "competing-lease", SourceID: "own-a"}, {Code: "competing-lease", SourceID: "own-z"},
		{Code: "competing-observation"}, {Code: "competing-observation", SourceID: "own-observation"}, {Code: "observation-owner-unknown"},
	}
	got, err := PreflightLinuxResource(in)
	if err != nil || got.Status != domain.LinuxResourceConflict || !reflect.DeepEqual(got.Diagnostics, want) {
		t.Fatalf("unexpected conflicts: %#v, %v", got, err)
	}
	for _, private := range []string{"private-tenant", "private-lease", "private-rule", "private-third-party", "unidentified-source"} {
		if strings.Contains(fmt.Sprint(got), private) {
			t.Fatalf("leaked private source: %#v", got)
		}
	}
	rng := rand.New(rand.NewSource(1))
	for i := 0; i < 30; i++ {
		rng.Shuffle(len(in.Leases), func(i, j int) { in.Leases[i], in.Leases[j] = in.Leases[j], in.Leases[i] })
		rng.Shuffle(len(in.Observed), func(i, j int) { in.Observed[i], in.Observed[j] = in.Observed[j], in.Observed[i] })
		again, err := PreflightLinuxResource(in)
		if err != nil || !reflect.DeepEqual(again, got) {
			t.Fatalf("input order changed result: %#v, %v", again, err)
		}
	}
}

func TestLinuxSourceDisclosureRequiresExplicitAuthorization(t *testing.T) {
	value := domain.LinuxResourceValue{Kind: domain.LinuxRouteTable, Family: domain.LinuxIPv4, Number: 500}
	in := linuxFixture(value)
	in.Leases = append(in.Leases, domain.LinuxResourceLease{TenantID: "tenant", Scope: linuxScope(), LeaseID: "private-same-tenant-lease", Value: value})
	in.Observed = []domain.LinuxObservedResource{
		{Scope: linuxScope(), SourceID: "private-same-tenant-observation", Owner: domain.LinuxOwnerLease, TenantID: "tenant", LeaseID: "private-same-tenant-lease", Value: value},
		{Scope: linuxScope(), SourceID: "private-own-source", Owner: domain.LinuxOwnerLease, TenantID: "tenant", LeaseID: "requested", Value: value},
	}
	got, err := PreflightLinuxResource(in)
	if err != nil || got.Status != domain.LinuxResourceConflict || len(got.MatchedObservationSources) != 0 || strings.Contains(fmt.Sprint(got), "private-") {
		t.Fatalf("unauthorized same-tenant source disclosed: %#v, %v", got, err)
	}
	in.Leases[1].SourceVisible = true
	in.Observed[0].SourceVisible = true
	in.Observed[1].SourceVisible = true
	got, err = PreflightLinuxResource(in)
	if err != nil || !strings.Contains(fmt.Sprint(got), "private-same-tenant-lease") || !strings.Contains(fmt.Sprint(got), "private-same-tenant-observation") || !reflect.DeepEqual(got.MatchedObservationSources, []string{"private-own-source"}) {
		t.Fatalf("authorized sources missing: %#v, %v", got, err)
	}
}

func TestLinuxUnknownEvidenceAndOwnershipDoNotProveAvailability(t *testing.T) {
	value := domain.LinuxResourceValue{Kind: domain.LinuxRulePriority, Family: domain.LinuxIPv6, Number: 1234}
	for _, tc := range []struct {
		name   string
		mutate func(*domain.LinuxResourcePreflightInput)
		code   string
	}{
		{"unverified lease", func(in *domain.LinuxResourcePreflightInput) { in.LeaseEvidence.Verified = false }, "evidence-incomplete-or-unverified"},
		{"incomplete observations", func(in *domain.LinuxResourcePreflightInput) { in.ObservationEvidence.Complete = false }, "evidence-incomplete-or-unverified"},
		{"stale lease", func(in *domain.LinuxResourcePreflightInput) { in.LeaseEvidence.Fresh = false }, "evidence-stale-or-unknown"},
		{"stale observation", func(in *domain.LinuxResourcePreflightInput) { in.ObservationEvidence.Fresh = false }, "evidence-stale-or-unknown"},
		{"inconsistent snapshots", func(in *domain.LinuxResourcePreflightInput) { in.Consistent = false }, "snapshot-consistency-unknown"},
		{"wrong scope", func(in *domain.LinuxResourcePreflightInput) { in.ObservationEvidence.Scope.NodeID = "other" }, "evidence-incomplete-or-unverified"},
		{"bad digest", func(in *domain.LinuxResourcePreflightInput) { in.LeaseEvidence.Digest = "invalid" }, "evidence-incomplete-or-unverified"},
		{"missing lease", func(in *domain.LinuxResourcePreflightInput) { in.Leases = nil }, "claim-lease-not-found"},
		{"mismatched lease", func(in *domain.LinuxResourcePreflightInput) { in.Leases[0].Value.Number++ }, "lease-does-not-match-claim"},
		{"unattributed observation", func(in *domain.LinuxResourcePreflightInput) {
			in.Observed = []domain.LinuxObservedResource{{Scope: linuxScope(), SourceID: "private", Owner: domain.LinuxOwnerUnknown, Value: value}}
		}, "observation-owner-unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := linuxFixture(value)
			tc.mutate(&input)
			got, err := PreflightLinuxResource(input)
			if err != nil || got.Status != domain.LinuxResourceUnknown || len(got.Diagnostics) != 1 || got.Diagnostics[0].Code != tc.code || strings.Contains(fmt.Sprint(got), "private") {
				t.Fatalf("expected unknown: %#v, %v", got, err)
			}
		})
	}
	in := linuxFixture(value)
	in.Leases = nil
	in.Observed = []domain.LinuxObservedResource{
		{Scope: linuxScope(), SourceID: "own-unverified", Owner: domain.LinuxOwnerLease, TenantID: "tenant", LeaseID: "requested", Value: value},
		{Scope: linuxScope(), SourceID: "third-party", Owner: domain.LinuxOwnerThirdParty, Value: value},
	}
	got, err := PreflightLinuxResource(in)
	want := []domain.LinuxResourceDiagnostic{{Code: "claim-lease-not-found"}, {Code: "competing-observation"}}
	if err != nil || got.Status != domain.LinuxResourceConflict || !reflect.DeepEqual(got.Diagnostics, want) || len(got.MatchedObservationSources) != 0 {
		t.Fatalf("missing lease must not hide known collision or verify ownership: %#v, %v", got, err)
	}
}

func TestLinuxResourceFamilyDomainsAndOwnLeaseOverreach(t *testing.T) {
	for _, kind := range []domain.LinuxResourceKind{domain.LinuxRouteTable, domain.LinuxRulePriority} {
		value := domain.LinuxResourceValue{Kind: kind, Family: domain.LinuxIPv4, Number: 200}
		in := linuxFixture(value)
		in.Observed = []domain.LinuxObservedResource{{Scope: linuxScope(), SourceID: "v6", Owner: domain.LinuxOwnerThirdParty, Value: domain.LinuxResourceValue{Kind: kind, Family: domain.LinuxIPv6, Number: 200}}}
		got, err := PreflightLinuxResource(in)
		if err != nil || got.Status != domain.LinuxResourceNoObservedConflict {
			t.Fatalf("different family %s: %#v, %v", kind, got, err)
		}
		in.Observed[0].Value.Family = domain.LinuxIPv4
		got, err = PreflightLinuxResource(in)
		if err != nil || got.Status != domain.LinuxResourceConflict {
			t.Fatalf("same family %s: %#v, %v", kind, got, err)
		}
	}
	mark := domain.LinuxResourceValue{Kind: domain.LinuxMarkMask, Family: domain.LinuxAllFamilies, Mask: 3}
	in := linuxFixture(mark)
	in.Observed = []domain.LinuxObservedResource{{Scope: linuxScope(), SourceID: "own", SourceVisible: true, Owner: domain.LinuxOwnerLease, TenantID: "tenant", LeaseID: "requested", Value: domain.LinuxResourceValue{Kind: domain.LinuxMarkMask, Family: domain.LinuxIPv4, Mask: 7}}}
	got, err := PreflightLinuxResource(in)
	if err != nil || got.Status != domain.LinuxResourceConflict || !reflect.DeepEqual(got.Diagnostics, []domain.LinuxResourceDiagnostic{{Code: "observation-exceeds-lease", SourceID: "own"}}) {
		t.Fatalf("own observation exceeds lease: %#v, %v", got, err)
	}
	in.Observed[0].Value.Mask = 4 // Disjoint bits are also outside the claimed lease.
	got, err = PreflightLinuxResource(in)
	if err != nil || got.Status != domain.LinuxResourceConflict || !reflect.DeepEqual(got.Diagnostics, []domain.LinuxResourceDiagnostic{{Code: "observation-exceeds-lease", SourceID: "own"}}) {
		t.Fatalf("disjoint observation exceeds lease: %#v, %v", got, err)
	}
	route := domain.LinuxResourceValue{Kind: domain.LinuxRouteTable, Family: domain.LinuxIPv4, Number: 200}
	in = linuxFixture(route)
	in.Observed = []domain.LinuxObservedResource{{Scope: linuxScope(), SourceID: "own", SourceVisible: true, Owner: domain.LinuxOwnerLease, TenantID: "tenant", LeaseID: "requested", Value: domain.LinuxResourceValue{Kind: domain.LinuxRouteTable, Family: domain.LinuxIPv6, Number: 200}}}
	got, err = PreflightLinuxResource(in)
	if err != nil || got.Status != domain.LinuxResourceConflict || !reflect.DeepEqual(got.Diagnostics, []domain.LinuxResourceDiagnostic{{Code: "observation-exceeds-lease", SourceID: "own"}}) {
		t.Fatalf("other-family observation exceeds lease: %#v, %v", got, err)
	}
}

func TestLinuxResourceRejectsInconsistentInput(t *testing.T) {
	value := domain.LinuxResourceValue{Kind: domain.LinuxMarkMask, Family: domain.LinuxAllFamilies, Mask: 3}
	for _, tc := range []struct {
		name   string
		mutate func(*domain.LinuxResourcePreflightInput)
	}{
		{"blank tenant", func(in *domain.LinuxResourcePreflightInput) { in.Claim.TenantID = "" }},
		{"blank node", func(in *domain.LinuxResourcePreflightInput) { in.Claim.Scope.NodeID = "" }},
		{"blank namespace", func(in *domain.LinuxResourcePreflightInput) { in.Claim.Scope.NetworkNamespaceID = "" }},
		{"zero mark mask", func(in *domain.LinuxResourcePreflightInput) { in.Claim.Value.Mask = 0 }},
		{"mark lease only one family", func(in *domain.LinuxResourcePreflightInput) { in.Claim.Value.Family = domain.LinuxIPv4 }},
		{"unknown kind", func(in *domain.LinuxResourcePreflightInput) { in.Claim.Value.Kind = "future" }},
		{"unknown family", func(in *domain.LinuxResourcePreflightInput) { in.Claim.Value.Family = "future" }},
		{"duplicate lease", func(in *domain.LinuxResourcePreflightInput) { in.Leases = append(in.Leases, in.Leases[0]) }},
		{"foreign node in scoped data", func(in *domain.LinuxResourcePreflightInput) { in.Leases[0].Scope.NodeID = "other" }},
		{"foreign namespace in scoped data", func(in *domain.LinuxResourcePreflightInput) { in.Leases[0].Scope.NetworkNamespaceID = "other" }},
		{"oversized leases", func(in *domain.LinuxResourcePreflightInput) {
			in.Leases = make([]domain.LinuxResourceLease, MaxLinuxResourceEntries+1)
		}},
		{"unknown owner", func(in *domain.LinuxResourcePreflightInput) {
			in.Observed = []domain.LinuxObservedResource{{Scope: linuxScope(), SourceID: "x", Owner: "future", Value: value}}
		}},
		{"untrusted lease owner", func(in *domain.LinuxResourcePreflightInput) {
			in.Observed = []domain.LinuxObservedResource{{Scope: linuxScope(), SourceID: "x", Owner: domain.LinuxOwnerLease, Value: value}}
		}},
		{"duplicate observation", func(in *domain.LinuxResourcePreflightInput) {
			in.Observed = []domain.LinuxObservedResource{{Scope: linuxScope(), SourceID: "x", Owner: domain.LinuxOwnerThirdParty, Value: value}, {Scope: linuxScope(), SourceID: "x", Owner: domain.LinuxOwnerThirdParty, Value: value}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := linuxFixture(value)
			tc.mutate(&input)
			got, err := PreflightLinuxResource(input)
			if err == nil || !reflect.DeepEqual(got, domain.LinuxResourcePreflight{}) {
				t.Fatalf("expected rejection: %#v, %v", got, err)
			}
		})
	}
}
