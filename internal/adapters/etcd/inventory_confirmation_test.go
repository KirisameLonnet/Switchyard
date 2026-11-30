package etcd

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"switchyard/internal/domain"
)

func TestInterfaceConfirmationPinsNativeObservationAndPersistsConsent(t *testing.T) {
	f := newInventoryAuthorityFixture(t)
	start := time.Now().UTC().Add(-10 * time.Second)
	o := f.observation(t, uuid.NewString(), "", 1, start).Observation
	o.Snapshot.NativeVersion = "fixture Linux v1"
	o.Snapshot.Interfaces[0].Identity = domain.InventoryInterfaceUncertain
	sign := func(o domain.InventoryObservation) domain.SignedInventoryObservation {
		t.Helper()
		o.SnapshotHash = hashInventorySnapshot(t, o.Snapshot)
		return f.sign(t, o)
	}
	proof := sign(o)
	ref := domain.InventoryInterfaceReference{Scope: f.scope, Source: f.source, InterfaceID: o.Snapshot.Interfaces[0].InterfaceID}
	encode := func(value any) []byte {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	request := domain.InventoryConfirmationRequest{Reference: ref, OperationID: "initial", ObservationSHA256: digestBytes(encode(proof))}
	state := func(want domain.InventoryIdentityState, revision uint64) {
		t.Helper()
		view, err := f.store.LookupOperatorInventoryInterfaceIdentity(f.ctx, ref)
		if err != nil || view.State != want || revision > 0 && (view.Confirmation == nil || view.Confirmation.Revision != revision) {
			t.Fatalf("identity state: %+v %v", view, err)
		}
	}
	state(domain.InventoryIdentityUnobserved, 0)
	if err := f.store.RecordInventoryObservation(f.ctx, f.scope.NodeRecoveryScope, proof); err != nil {
		t.Fatal(err)
	}
	state(domain.InventoryIdentityUnconfirmed, 0)
	c, err := f.store.ConfirmInventoryInterface(f.ctx, encode(request))
	if err != nil || c.Revision != 1 || c.ActorID != "mtls:v1:"+f.store.writer.writerCertificateDigest || c.ObservationSHA256 != request.ObservationSHA256 {
		t.Fatalf("confirmation: %+v %v", c, err)
	}
	state(domain.InventoryIdentityConfirmed, 1)
	if retry, err := f.store.ConfirmInventoryInterface(f.ctx, encode(request)); err != nil || retry != c {
		t.Fatalf("exact replay: %+v %v", retry, err)
	}
	bad := request
	bad.ObservationSHA256 = digestBytes([]byte("another proof"))
	if _, err := f.store.ConfirmInventoryInterface(f.ctx, encode(bad)); !errors.Is(err, ErrInventoryConfirmationConflict) {
		t.Fatalf("operation ID reused: %v", err)
	}
	// Competing explicit confirmations with the same base cannot both advance.
	first, second := request, request
	first.OperationID = "race-a"
	second.OperationID = "race-b"
	first.ExpectedRevision = 1
	second.ExpectedRevision = 1
	firstRaw, secondRaw := encode(first), encode(second)
	results := make(chan error, 2)
	for _, raw := range [][]byte{firstRaw, secondRaw} {
		go func() { _, err := f.store.ConfirmInventoryInterface(f.ctx, raw); results <- err }()
	}
	wins, conflicts := 0, 0
	for range 2 {
		err := <-results
		if err == nil {
			wins++
		} else if errors.Is(err, ErrInventoryConfirmationConflict) {
			conflicts++
		} else {
			t.Fatal(err)
		}
	}
	if wins != 1 || conflicts != 1 {
		t.Fatalf("concurrent revision accepted: wins=%d conflicts=%d", wins, conflicts)
	}
	state(domain.InventoryIdentityConfirmed, 2)
	// The signed original and its reported uncertainty were never rewritten.
	view, err := f.store.LookupInventoryObservation(f.ctx, f.scope, f.source)
	if err != nil || view.LastObservation.Signature != proof.Signature || view.LastObservation.Observation.Snapshot.Interfaces[0].Identity != domain.InventoryInterfaceUncertain {
		t.Fatal("consent changed the signed inventory")
	}
	o.Sequence++
	o.ObservedAt = start.Add(time.Second).Format(time.RFC3339Nano)
	o.Snapshot.Interfaces[0].NativeName = "renamed0"
	proof = sign(o)
	if err := f.store.RecordInventoryObservation(f.ctx, f.scope.NodeRecoveryScope, proof); err != nil {
		t.Fatal(err)
	}
	state(domain.InventoryIdentityConfirmed, 2)
	stale := request
	stale.OperationID = "old-envelope"
	stale.ExpectedRevision = 2
	if _, err := f.store.ConfirmInventoryInterface(f.ctx, encode(stale)); !errors.Is(err, domain.ErrInventoryConfirmation) {
		t.Fatalf("old envelope accepted: %v", err)
	}
	other := o
	other.Scope.IngressPointID = "other-point"
	other.Sequence = 1
	if err := f.store.RecordInventoryObservation(f.ctx, f.scope.NodeRecoveryScope, sign(other)); err != nil {
		t.Fatal(err)
	}
	otherRef := ref
	otherRef.Scope = other.Scope
	if view, err := f.store.LookupOperatorInventoryInterfaceIdentity(f.ctx, otherRef); err != nil || view.State != domain.InventoryIdentityUnconfirmed || view.Confirmation != nil {
		t.Fatalf("consent crossed ingress point: %+v %v", view, err)
	}
	deleted := o
	deleted.Sequence++
	deleted.ObservedAt = start.Add(2 * time.Second).Format(time.RFC3339Nano)
	deleted.Snapshot.Interfaces = []domain.InventoryInterface{}
	if err := f.store.RecordInventoryObservation(f.ctx, f.scope.NodeRecoveryScope, sign(deleted)); err != nil {
		t.Fatal(err)
	}
	state(domain.InventoryIdentityMissing, 2)
	if replay, err := f.store.ConfirmInventoryInterface(f.ctx, encode(request)); err != nil || replay != c {
		t.Fatalf("historical replay lost its original receipt: %+v %v", replay, err)
	}
	state(domain.InventoryIdentityMissing, 2)
	rebuilt := o
	rebuilt.Sequence = deleted.Sequence + 1
	rebuilt.ObservedAt = start.Add(3 * time.Second).Format(time.RFC3339Nano)
	rebuilt.Snapshot.Interfaces = append([]domain.InventoryInterface{}, o.Snapshot.Interfaces...)
	rebuilt.Snapshot.Interfaces[0].InterfaceID = "rebuilt-id"
	if err := f.store.RecordInventoryObservation(f.ctx, f.scope.NodeRecoveryScope, sign(rebuilt)); err != nil {
		t.Fatal(err)
	}
	newRef := ref
	newRef.InterfaceID = "rebuilt-id"
	if view, err := f.store.LookupOperatorInventoryInterfaceIdentity(f.ctx, newRef); err != nil || view.State != domain.InventoryIdentityUnconfirmed || view.Confirmation != nil {
		t.Fatalf("same name inherited consent: %+v %v", view, err)
	}
	// Even a signed claim that reuses the former ID cannot carry consent into
	// a new boot. An explicit new operation is required.
	rebooted := o
	rebooted.PreviousBootID = o.BootID
	rebooted.BootID = uuid.NewString()
	rebooted.Sequence = 1
	rebooted.ObservedAt = start.Add(4 * time.Second).Format(time.RFC3339Nano)
	newProof := sign(rebooted)
	if err := f.store.RecordInventoryObservation(f.ctx, f.scope.NodeRecoveryScope, newProof); err != nil {
		t.Fatal(err)
	}
	state(domain.InventoryIdentityUnconfirmed, 2)
	next := request
	next.OperationID = "confirm-new-boot"
	next.ExpectedRevision = 2
	next.ObservationSHA256 = digestBytes(encode(newProof))
	if c, err := f.store.ConfirmInventoryInterface(f.ctx, encode(next)); err != nil || c.Revision != 3 {
		t.Fatalf("explicit new boot confirmation: %+v %v", c, err)
	}
	state(domain.InventoryIdentityConfirmed, 3)
	keys := inventoryInterfaceConfirmationKeys(f.root, ref)
	if _, err := f.primary.Delete(f.ctx, keys.current); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.LookupOperatorInventoryInterfaceIdentity(f.ctx, ref); !errors.Is(err, ErrInventoryState) {
		t.Fatalf("torn consent was hidden: %v", err)
	}
	next.ExpectedRevision = 0
	next.OperationID = "cannot-recreate"
	if _, err := f.store.ConfirmInventoryInterface(f.ctx, encode(next)); !errors.Is(err, ErrInventoryState) {
		t.Fatalf("missing pointer reused identity history: %v", err)
	}
}
