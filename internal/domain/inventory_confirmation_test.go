package domain

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
)

func confirmationFixture(t *testing.T) (InventoryConfirmationRequest, SignedInventoryObservation, time.Time, ed25519.PrivateKey) {
	t.Helper()
	now := time.Now().UTC()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := InventorySnapshot{NativeVersion: "fixture OS v1", Complete: true, Visibility: SubjectVisibilityUnknown, Interfaces: []InventoryInterface{{InterfaceID: uuid.NewString(), Identity: InventoryInterfaceUncertain, NativeConfigID: "interfaces/slot", NativeName: "native0", NativeDescription: "native description", AddressFamilies: []string{"ipv4"}, Link: InventoryLinkUnknown}}}
	hash, _ := snapshot.Hash()
	proof, err := SignInventoryObservation(InventoryObservation{SchemaVersion: InventoryObservationVersion, AuthorityID: "authority", AuthorityEpoch: "epoch", AuthorityGeneration: 1, Scope: InventoryObservationScope{NodeRecoveryScope: NodeRecoveryScope{TenantID: "tenant", NodeID: "node", NamespaceID: "root"}, IngressPointID: "point"}, Source: InventorySource{Kind: InventoryLinuxNetlink, NativeKey: "native-domain"}, BootID: uuid.NewString(), Sequence: 1, ObservedAt: now.Format(time.RFC3339Nano), SnapshotHash: hash, Snapshot: snapshot}, key)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(proof)
	sum := sha256.Sum256(raw)
	return InventoryConfirmationRequest{Reference: InventoryInterfaceReference{Scope: proof.Observation.Scope, Source: proof.Observation.Source, InterfaceID: snapshot.Interfaces[0].InterfaceID}, OperationID: "confirm", ObservationSHA256: hex.EncodeToString(sum[:])}, proof, now, key
}

func TestInterfaceConfirmationDoesNotFollowNamesBootsOrScopes(t *testing.T) {
	request, original, now, key := confirmationFixture(t)
	confirmation, err := BuildInventoryInterfaceConfirmation(request, original, "operator", 1, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name  string
		edit  func(*InventoryObservation)
		state InventoryIdentityState
	}{
		{"original", func(*InventoryObservation) {}, InventoryIdentityConfirmed},
		{"rename", func(o *InventoryObservation) { o.Sequence++; o.Snapshot.Interfaces[0].NativeName = "renamed0" }, InventoryIdentityConfirmed},
		{"configuration changed", func(o *InventoryObservation) { o.Snapshot.Interfaces[0].NativeConfigID = "interfaces/other" }, InventoryIdentityUnconfirmed},
		{"boot changed", func(o *InventoryObservation) { o.PreviousBootID = o.BootID; o.BootID = uuid.NewString() }, InventoryIdentityUnconfirmed},
		{"authority changed", func(o *InventoryObservation) { o.AuthorityEpoch = "successor"; o.AuthorityGeneration++ }, InventoryIdentityUnconfirmed},
		{"source version changed", func(o *InventoryObservation) { o.Snapshot.NativeVersion = "fixture OS v2" }, InventoryIdentityUnconfirmed},
		{"deleted", func(o *InventoryObservation) { o.Snapshot.Interfaces = []InventoryInterface{} }, InventoryIdentityMissing},
		{"same-name replacement", func(o *InventoryObservation) { o.Snapshot.Interfaces[0].InterfaceID = uuid.NewString() }, InventoryIdentityMissing},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw, _ := json.Marshal(original.Observation)
			var o InventoryObservation
			_ = json.Unmarshal(raw, &o)
			test.edit(&o)
			o.SnapshotHash, _ = o.Snapshot.Hash()
			proof, err := SignInventoryObservation(o, key)
			if err != nil {
				t.Fatal(err)
			}
			view, err := AssessInventoryInterfaceIdentity(request.Reference, InventoryObservationView{Freshness: InventoryFresh, LastObservation: &proof}, &confirmation, now)
			if err != nil || view.State != test.state {
				t.Fatalf("assessment: %+v %v", view, err)
			}
		})
	}
	for _, view := range []InventoryObservationView{{Freshness: InventoryStale, LastObservation: &original}, {Freshness: InventoryFresh, LastObservation: &original}} {
		result, err := AssessInventoryInterfaceIdentity(request.Reference, view, &confirmation, now.Add(3*time.Minute))
		if err != nil || result.State != InventoryIdentityStale {
			t.Fatalf("expired consent became effective: %+v %v", result, err)
		}
	}
	other := request.Reference
	other.Scope.IngressPointID = "other-point"
	if _, err := AssessInventoryInterfaceIdentity(other, InventoryObservationView{Freshness: InventoryFresh, LastObservation: &original}, &confirmation, now); err == nil {
		t.Fatal("attached confirmation across points")
	}
	unknown, err := AssessInventoryInterfaceIdentity(request.Reference, InventoryObservationView{Freshness: InventoryUnknown}, &confirmation, now)
	if err != nil || unknown.State != InventoryIdentityUnobserved || unknown.Confirmation == nil {
		t.Fatalf("unknown observation was invented or history lost: %+v %v", unknown, err)
	}
	if original.Observation.Snapshot.Interfaces[0].Identity != InventoryInterfaceUncertain {
		t.Fatal("confirmation rewrote node identity")
	}
}

func TestInterfaceConfirmationRequiresExactFreshObservationAndRevision(t *testing.T) {
	request, proof, now, _ := confirmationFixture(t)
	for _, test := range []struct {
		name     string
		edit     func(*InventoryConfirmationRequest, *SignedInventoryObservation)
		revision uint64
		at       time.Time
	}{
		{"wrong digest", func(r *InventoryConfirmationRequest, _ *SignedInventoryObservation) {
			r.ObservationSHA256 = string(make([]byte, 64))
		}, 1, now},
		{"wrong interface", func(r *InventoryConfirmationRequest, _ *SignedInventoryObservation) {
			r.Reference.InterfaceID = "not-present"
		}, 1, now},
		{"wrong revision", func(*InventoryConfirmationRequest, *SignedInventoryObservation) {}, 2, now},
		{"expired", func(*InventoryConfirmationRequest, *SignedInventoryObservation) {}, 1, now.Add(3 * time.Minute)},
		{"unknown source version", func(_ *InventoryConfirmationRequest, p *SignedInventoryObservation) {
			p.Observation.Snapshot.NativeVersion = ""
		}, 1, now},
		{"unknown schema", func(_ *InventoryConfirmationRequest, p *SignedInventoryObservation) {
			p.Observation.SchemaVersion = "unknown"
		}, 1, now},
	} {
		t.Run(test.name, func(t *testing.T) {
			r, p := request, proof
			test.edit(&r, &p)
			if _, err := BuildInventoryInterfaceConfirmation(r, p, "operator", test.revision, test.at); err == nil {
				t.Fatal("accepted incompatible confirmation")
			}
		})
	}
}
