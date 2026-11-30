package domain

import (
	"crypto/sha256"
	"encoding/hex"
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
		{"ambiguous version", func(s *InventorySnapshot) { s.NativeVersion = "Linux\nunknown" }},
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

func TestInventoryVersionChangesTheSignedSnapshotHash(t *testing.T) {
	snapshot := InventorySnapshot{Complete: true, Visibility: SubjectVisibilityUnknown, Interfaces: []InventoryInterface{}}
	legacy, err := snapshot.Hash()
	if err != nil {
		t.Fatal(err)
	}
	// Optional source metadata must not invalidate already signed v1 records.
	oldBytes := []byte(`{"complete":true,"visibility":"unknown","interfaces":[]}`)
	oldSum := sha256.Sum256(oldBytes)
	if legacy != hex.EncodeToString(oldSum[:]) {
		t.Fatal("legacy v1 snapshot bytes changed")
	}
	snapshot.NativeVersion = "OPNsense 26.1.11_10; FreeBSD 14.3-RELEASE-p16"
	current, err := snapshot.Hash()
	if err != nil || current == legacy {
		t.Fatalf("native version was not bound to the snapshot: %v", err)
	}
	snapshot.NativeVersion = "OPNsense unverified-build"
	changed, err := snapshot.Hash()
	if err != nil || current == changed {
		t.Fatalf("native version change retained its digest: %v", err)
	}
}
