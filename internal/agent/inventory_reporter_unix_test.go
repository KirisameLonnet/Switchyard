//go:build linux || freebsd

package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
	"switchyard/internal/domain"
)

// Synthetic native-object cookies exercise the durable identity/WAL contract;
// actual kernel collection is tested separately in an isolated namespace.
func TestInventoryReporterDurableRetryAndInterfaceRetirement(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	r := InventoryReporter{JournalDirectory: directory, Scope: domain.InventoryObservationScope{NodeRecoveryScope: domain.NodeRecoveryScope{
		TenantID: "tenant", NodeID: "node", NamespaceID: "namespace"}, IngressPointID: "point"}, Source: domain.InventorySource{Kind: domain.InventoryLinuxNetlink, NativeKey: "native"},
		AuthorityID: "authority", AuthorityEpoch: "epoch", AuthorityGeneration: 1}
	census := NativeInventoryCensus{BootID: uuid.NewString(), Interfaces: []NativeInventoryInterface{{Continuity: "kernel-object-a",
		Interface: domain.InventoryInterface{Identity: domain.InventoryInterfaceUncertain, NativeName: "native0", NativeDescription: "Native alias", AddressFamilies: []string{"ipv4"}, Link: domain.InventoryLinkUp, MTU: 1500}}}}
	var remote domain.InventoryObservationCursor
	var accepted domain.SignedInventoryObservation
	lostACK := errors.New("ACK lost after acceptance")
	drop := true
	transport := InventoryReporterTransport{Cursor: func(context.Context) (domain.InventoryObservationCursor, error) { return remote, nil },
		Record: func(_ context.Context, proof domain.SignedInventoryObservation) error {
			accepted = proof
			remote = domain.InventoryObservationCursor{NodeBootID: proof.Observation.BootID, PreviousNodeBootID: proof.Observation.PreviousBootID, LastObservation: &accepted}
			if drop {
				return lostACK
			}
			return nil
		}}
	collect := func(context.Context) (NativeInventoryCensus, error) { return census, nil }
	if _, err := r.ReportInventory(t.Context(), key, transport, collect); !errors.Is(err, lostACK) {
		t.Fatal(err)
	}
	original, _ := json.Marshal(accepted)
	drop = false
	census.Interfaces[0].Interface.NativeName = "renamed0"
	replay, err := r.ReportInventory(t.Context(), key, transport, collect)
	raw, _ := json.Marshal(replay)
	if err != nil || !bytes.Equal(raw, original) {
		t.Fatalf("unknown ACK must replay exact original: %s %v", raw, err)
	}
	firstID := replay.Observation.Snapshot.Interfaces[0].InterfaceID
	rename, err := r.ReportInventory(t.Context(), key, transport, collect)
	if err != nil || rename.Observation.Sequence != 2 || rename.Observation.Snapshot.Interfaces[0].InterfaceID != firstID ||
		rename.Observation.Snapshot.Interfaces[0].NativeName != "renamed0" {
		t.Fatalf("rename lost identity: %+v %v", rename, err)
	}
	census.Interfaces = []NativeInventoryInterface{}
	deleted, err := r.ReportInventory(t.Context(), key, transport, collect)
	if err != nil || len(deleted.Observation.Snapshot.Interfaces) != 0 || !deleted.Observation.Snapshot.Complete {
		t.Fatalf("delete did not publish complete absence: %+v %v", deleted, err)
	}
	census.Interfaces = []NativeInventoryInterface{{Continuity: "kernel-object-b", Interface: rename.Observation.Snapshot.Interfaces[0]}}
	census.Interfaces[0].Interface.NativeName = "native0"
	rebuilt, err := r.ReportInventory(t.Context(), key, transport, collect)
	if err != nil || rebuilt.Observation.Snapshot.Interfaces[0].InterfaceID == firstID {
		t.Fatalf("same name inherited retired ID: %+v %v", rebuilt, err)
	}
	journal, err := openNodeJournalRaw(directory)
	if err != nil {
		t.Fatal(err)
	}
	state, found, err := readInventoryReporter(journal, r.Scope.NodeRecoveryScope, key)
	journal.close()
	if err != nil || !found || len(state.Leases) != 2 || len(state.Pending) != 0 {
		t.Fatalf("invalid durable state: %+v %v", state, err)
	}
	retired := false
	for _, lease := range state.Leases {
		if lease.InterfaceID == firstID {
			retired = lease.Retired
		}
	}
	if !retired {
		t.Fatal("removed interface tombstone was lost")
	}
	// Losing or changing the identity map cannot silently reconstruct it from names.
	stored, err := os.ReadFile(filepath.Join(directory, inventoryReporterFile))
	if err != nil {
		t.Fatal(err)
	}
	changed := bytes.Replace(stored, []byte("kernel-object-a"), []byte("kernel-object-c"), 1)
	if err := os.WriteFile(filepath.Join(directory, inventoryReporterFile), changed, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.ReportInventory(t.Context(), key, transport, collect); !errors.Is(err, ErrInventoryReporter) {
		t.Fatalf("tampered signed registry accepted: %v", err)
	}
	if err := os.Remove(filepath.Join(directory, inventoryReporterFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := r.ReportInventory(t.Context(), key, transport, collect); !errors.Is(err, ErrInventoryReporter) {
		t.Fatalf("lost registry minted replacement identities: %v", err)
	}
}
