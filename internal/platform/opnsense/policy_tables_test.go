package opnsense

import (
	"net/netip"
	"slices"
	"testing"

	"switchyard/internal/domain"
)

func TestObsoletePolicyTables(t *testing.T) {
	const live, kept, old1, old2 = "sy_pt_00000000000000a1", "sy_pt_00000000000000a2", "sy_pt_00000000000000b1", "sy_pt_00000000000000b2"
	listing := "__lan_network\nbogons\nsshlockout\nsy_dns_0123456789abcdef01234567\nsy_pt_UPPERCASE00000000\nsy_pt_short\n" +
		live + "\n" + kept + "\n" + old2 + "\n" + old1 + "\n" + old1 + "\n"
	rules := "pass in quick on vtnet1 route-to (vtnet1 10.30.0.10) inet from 10.30.0.50 to <" + live + "> flags S/SA keep state\n" +
		"block drop in quick from <sshlockout> to any\n"
	got := obsoletePolicyTables(listing, rules, map[string]bool{kept: true})
	if want := []string{old1, old2}; !slices.Equal(got, want) {
		t.Fatalf("obsolete = %v, want %v", got, want)
	}
	// A referenced table survives even when the program no longer lists it,
	// and a program that lists everything kills nothing.
	if got := obsoletePolicyTables(listing, rules, map[string]bool{kept: true, old1: true, old2: true}); len(got) != 0 {
		t.Fatalf("obsolete = %v, want none", got)
	}
	// A name that is only a prefix of a referenced table is not a reference.
	if got := obsoletePolicyTables(old1+"\n", "to <"+old1+"0> x", nil); !slices.Equal(got, []string{old1}) {
		t.Fatalf("prefix reference protected a table: %v", got)
	}
}

func TestChangedTablePrefixes(t *testing.T) {
	before := tablePrefixSet("11.0.0.0/24\n11.0.2.0/24\n198.51.100.7\n")
	after := tablePrefixSet("11.0.0.0/24 11.0.4.0/24 198.51.100.7/32 not-a-prefix")
	if len(before) != 3 || !before[netip.MustParsePrefix("198.51.100.7/32")] || len(after) != 3 {
		t.Fatalf("parsed sets: %v %v", before, after)
	}
	got := changedTablePrefixes(before, after)
	want := []netip.Prefix{netip.MustParsePrefix("11.0.2.0/24"), netip.MustParsePrefix("11.0.4.0/24")}
	if !slices.Equal(got, want) {
		t.Fatalf("changed = %v, want %v", got, want)
	}
	if len(changedTablePrefixes(before, before)) != 0 {
		t.Fatal("identical sets report a change")
	}
}

func TestTableOnlyUpdate(t *testing.T) {
	table := domain.OPNsensePolicyRule{TableBacked: true, Table: "sy_pt_00000000000000a1", RuleID: "chnroutes",
		Source: netip.MustParsePrefix("10.30.0.50/32"), Destinations: []netip.Prefix{netip.MustParsePrefix("11.0.0.0/24")}}
	p := domain.OPNsensePolicyPreparation{Program: domain.OPNsensePolicyProgram{Rules: []domain.OPNsensePolicyRule{table}},
		GroupBeforeDigest: "g1", CandidateGroupDigest: "g1"}
	if !TableOnlyUpdate(p) {
		t.Fatal("equal groups with a table must be a members-only update")
	}
	changed := p
	changed.CandidateGroupDigest = "g2"
	if TableOnlyUpdate(changed) {
		t.Fatal("a changed rule group must keep the protect flow")
	}
	noTable := p
	noTable.Program = domain.OPNsensePolicyProgram{}
	if TableOnlyUpdate(noTable) {
		t.Fatal("a program without tables has no members to swap")
	}
	withdrawal := p
	withdrawal.WithdrawFrom = &domain.OPNsensePolicyProgram{}
	if TableOnlyUpdate(withdrawal) {
		t.Fatal("a withdrawal must keep the protect flow")
	}
}
