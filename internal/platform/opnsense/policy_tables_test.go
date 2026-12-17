package opnsense

import (
	"slices"
	"testing"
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
