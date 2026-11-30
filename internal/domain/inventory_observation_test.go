package domain

import (
	"errors"
	"testing"
)

func TestInventorySnapshotRequiresCompleteCanonicalRecords(t *testing.T) {
	full := func() InventorySnapshot {
		return InventorySnapshot{Complete: true, Visibility: SubjectVisibilityUnknown,
			Interfaces: []InventoryInterface{{InterfaceID: "stable-1", Identity: InventoryInterfaceKnown,
				NativeConfigID: "native-config-1", NativeName: "shared-name",
				AddressFamilies: []string{"ipv4", "ipv6"}, Link: InventoryLinkUnknown}}}
	}
	if hash, err := full().Hash(); err != nil || !proofDigest(hash) {
		t.Fatalf("complete unknown-link observations should be hashable: %q, %v", hash, err)
	}
	for _, test := range []struct {
		name string
		edit func(*InventorySnapshot)
	}{
		{"partial", func(s *InventorySnapshot) { s.Complete = false }},
		{"missing list", func(s *InventorySnapshot) { s.Interfaces = nil }},
		{"unknown visibility", func(s *InventorySnapshot) { s.Visibility = "unrecognized" }},
		{"missing native continuity", func(s *InventorySnapshot) { s.Interfaces[0].NativeConfigID = "" }},
		{"duplicate native configuration", func(s *InventorySnapshot) {
			other := s.Interfaces[0]
			other.InterfaceID = "stable-2"
			s.Interfaces = append(s.Interfaces, other)
		}},
		{"noncanonical families", func(s *InventorySnapshot) { s.Interfaces[0].AddressFamilies = []string{"ipv6", "ipv4"} }},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := full()
			test.edit(&input)
			if hash, err := input.Hash(); hash != "" || !errors.Is(err, ErrInventoryObservation) {
				t.Fatalf("invalid snapshot was hashable: %q, %v", hash, err)
			}
		})
	}
	empty := full()
	empty.Interfaces = []InventoryInterface{}
	empty.Visibility = SubjectAggregate
	if hash, err := empty.Hash(); err != nil || !proofDigest(hash) {
		t.Fatalf("confirmed complete empty aggregate observation was refused: %q, %v", hash, err)
	}
}
