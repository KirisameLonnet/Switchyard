//go:build linux || freebsd

package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"github.com/google/uuid"
	"os"
	"switchyard/internal/domain"
	"switchyard/internal/inventory"
	"testing"
)

func TestSignedNativeClientsStayAtTheirExactIngress(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	scope := domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "node", NamespaceID: "namespace"}
	peer := domain.InventoryClient{Kind: "lan", LocalKey: "02:00:00:00:00:01", NativeName: "device", Addresses: []string{"192.0.2.10/32"}, Sources: []string{"neighbor-v4"}, Visibility: domain.SubjectIndividual, State: "observed"}
	census := NativeInventoryCensus{BootID: uuid.NewString(), Interfaces: []NativeInventoryInterface{{Continuity: "native-object", Interface: domain.InventoryInterface{NativeName: "lan0", Identity: domain.InventoryInterfaceUncertain, AddressFamilies: []string{"ipv4"}, Link: domain.InventoryLinkUp}}}, Clients: &NativeClientCensus{Interfaces: []string{"lan0"}, Coverage: []string{"neighbor-v4"}, Clients: []inventory.ClientCandidate{{Interface: "lan0", Client: peer}}}}
	report := func(point string) domain.SignedInventoryObservation {
		r := InventoryReporter{JournalDirectory: directory, Scope: domain.InventoryObservationScope{NodeRecoveryScope: scope, IngressPointID: point}, Source: domain.InventorySource{Kind: domain.InventoryLinuxNetlink, NativeKey: "native"}, AuthorityID: "authority", AuthorityEpoch: "epoch", AuthorityGeneration: 1}
		transport := InventoryReporterTransport{Cursor: func(context.Context) (domain.InventoryObservationCursor, error) {
			return domain.InventoryObservationCursor{}, nil
		}, Record: func(_ context.Context, p domain.SignedInventoryObservation) error {
			return p.Verify("authority", domain.NodeRecoverySigner{Scope: scope, PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))})
		}}
		proof, err := r.ReportInventory(t.Context(), key, transport, func(context.Context) (NativeInventoryCensus, error) { return census, nil })
		if err != nil {
			t.Fatal(err)
		}
		return proof
	}
	a, b := report("point-a"), report("point-b")
	ca, cb := a.Observation.Snapshot.Clients.Clients[0], b.Observation.Snapshot.Clients.Clients[0]
	if ca.InterfaceID == "" || ca.InterfaceID != cb.InterfaceID || ca.CandidateID == cb.CandidateID {
		t.Fatal("local interface continuity must survive, but client fingerprints must not cross ingress points")
	}
	altered := a
	altered.Observation.Scope.IngressPointID = "point-b"
	if altered.Verify("authority", domain.NodeRecoverySigner{Scope: scope, PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}) == nil {
		t.Fatal("signed client census moved to another ingress")
	}
}
