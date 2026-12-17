package main

import (
	"encoding/json"
	"os"
	"testing"
)

func TestPoolIsDistinctNonAdjacentAndShaped(t *testing.T) {
	raw, err := os.ReadFile("../../../../deploy/takeover-prep/bench/profile-wrtdorm.json")
	if err != nil {
		t.Fatal(err)
	}
	var p profileFile
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{p.MainTablePrefixRoutes, 16533} {
		got := pool(p.Histogram, n)
		if len(got) != n {
			t.Fatalf("want %d prefixes, got %d", n, len(got))
		}
		var prevEnd uint64
		for i, prefix := range got {
			if prefix != prefix.Masked() {
				t.Fatalf("%v is not canonical", prefix)
			}
			a := prefix.Addr().As4()
			start := uint64(a[0])<<24 | uint64(a[1])<<16 | uint64(a[2])<<8 | uint64(a[3])
			if i > 0 && start <= prevEnd {
				t.Fatalf("%v overlaps or touches the previous prefix", prefix)
			}
			prevEnd = start + 1<<(32-prefix.Bits())
		}
	}
}
