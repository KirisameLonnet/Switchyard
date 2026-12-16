package etcd

import (
	"strings"
	"testing"
)

func TestWorkIdentifiersAreSiteQualifiedAndSingleSiteLayoutIsUnchanged(t *testing.T) {
	legacy := makeWorkID("tenant", "idem")
	if legacy != makeSiteWorkID("", "tenant", "idem") {
		t.Fatal("single-site work id changed")
	}
	a, b := makeSiteWorkID("dorm", "tenant", "idem"), makeSiteWorkID("office", "tenant", "idem")
	if a == b || a == legacy || b == legacy {
		t.Fatal("the same idempotency key must not give the same work id at two sites")
	}
	for _, id := range []string{legacy, a, b} {
		if !strings.HasPrefix(id, "work-") || len(id) != 69 {
			t.Fatalf("work id keeps its format: %q", id)
		}
	}
	if (&Store{site: "dorm"}).workID("tenant", "idem") != a || (&Store{}).workID("tenant", "idem") != legacy {
		t.Fatal("store did not apply its site")
	}
}

func TestSiteQualifiedSequenceKeysSortBySequenceThenSite(t *testing.T) {
	if siteSequence(7, "") != "00000000000000000007" {
		t.Fatal("legacy sequence key changed")
	}
	k := []string{siteSequence(9, "dorm"), siteSequence(10, "dorm"), siteSequence(10, "office"), siteSequence(11, "")}
	for i := 1; i < len(k); i++ {
		if k[i-1] >= k[i] {
			t.Fatalf("keys do not sort numerically then by site: %v", k)
		}
	}
}
