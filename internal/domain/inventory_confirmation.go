package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"time"
)

const InventoryInterfaceConfirmationVersion = "switchyard.interface-confirmation.v1"

const AuthOperationInventoryConfirm = "inventory.confirm-interface"

var ErrInventoryConfirmation = errors.New("invalid inventory interface confirmation")

// InventoryInterfaceReference never matches by native name or configuration
// label. The observed interface ID is scoped to its exact signed origin.
type InventoryInterfaceReference struct {
	Scope       InventoryObservationScope `json:"scope"`
	Source      InventorySource           `json:"source"`
	InterfaceID string                    `json:"interfaceId"`
}

func (r InventoryInterfaceReference) Valid() bool {
	return r.Scope.Valid() && r.Source.Valid() && inventoryID(r.InterfaceID)
}
func (r InventoryInterfaceReference) Digest() string {
	raw, _ := json.Marshal(r)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

type InventoryConfirmationRequest struct {
	Reference         InventoryInterfaceReference `json:"reference"`
	OperationID       string                      `json:"operationId"`
	ExpectedRevision  uint64                      `json:"expectedRevision"`
	ObservationSHA256 string                      `json:"observationSha256"`
}

func (r InventoryConfirmationRequest) Valid() bool {
	return r.Reference.Valid() && inventoryID(r.OperationID) && inventoryDigest(r.ObservationSHA256) && r.ExpectedRevision < math.MaxInt64
}

// A confirmation records explicit consent for one observed interface in one
// boot and authority generation. It neither rewrites a node signature nor
// grants policy management or evidence of path reachability.
type InventoryInterfaceConfirmation struct {
	SchemaVersion       string                      `json:"schemaVersion"`
	Reference           InventoryInterfaceReference `json:"reference"`
	AuthorityID         string                      `json:"authorityId"`
	AuthorityEpoch      string                      `json:"authorityEpoch"`
	AuthorityGeneration uint64                      `json:"authorityGeneration"`
	Revision            uint64                      `json:"revision"`
	ActorID             string                      `json:"actorId"`
	OperationID         string                      `json:"operationId"`
	BootID              string                      `json:"bootId"`
	NativeConfigID      string                      `json:"nativeConfigId,omitempty"`
	NativeVersion       string                      `json:"nativeVersion"`
	ObservationSHA256   string                      `json:"observationSha256"`
	ObservationSequence uint64                      `json:"observationSequence"`
	SnapshotHash        string                      `json:"snapshotHash"`
	ObservedAt          string                      `json:"observedAt"`
}

func (c InventoryInterfaceConfirmation) Valid() bool {
	return c.SchemaVersion == InventoryInterfaceConfirmationVersion && c.Reference.Valid() && inventoryID(c.AuthorityID) && inventoryID(c.AuthorityEpoch) && c.AuthorityGeneration > 0 &&
		c.Revision > 0 && c.Revision <= math.MaxInt64 && inventoryID(c.ActorID) && inventoryID(c.OperationID) && ValidInventoryBootID(c.BootID) && (c.NativeConfigID == "" || inventoryID(c.NativeConfigID)) &&
		inventoryID(c.NativeVersion) && inventoryDigest(c.ObservationSHA256) && inventoryDigest(c.SnapshotHash) && c.ObservationSequence > 0 && !(InventoryObservation{ObservedAt: c.ObservedAt}).Time().IsZero()
}

type InventoryIdentityState string

const (
	InventoryIdentityUnobserved  InventoryIdentityState = "unobserved"
	InventoryIdentityMissing     InventoryIdentityState = "missing"
	InventoryIdentityStale       InventoryIdentityState = "stale"
	InventoryIdentityUnconfirmed InventoryIdentityState = "requires-confirmation"
	InventoryIdentityConfirmed   InventoryIdentityState = "confirmed"
)

type InventoryInterfaceIdentityView struct {
	State        InventoryIdentityState          `json:"state"`
	Confirmation *InventoryInterfaceConfirmation `json:"confirmation,omitempty"`
}

func inventoryDigest(value string) bool {
	if len(value) != 64 {
		return false
	}
	raw, err := hex.DecodeString(value)
	return err == nil && hex.EncodeToString(raw) == value
}

// BuildInventoryInterfaceConfirmation is a pure projection. The caller must
// verify the signature, active authority, current boot, freshness, permission
// and exact observation in the final persistence transaction.
func BuildInventoryInterfaceConfirmation(request InventoryConfirmationRequest, proof SignedInventoryObservation, actor string, revision uint64, now time.Time) (InventoryInterfaceConfirmation, error) {
	var empty InventoryInterfaceConfirmation
	o := proof.Observation
	if _, err := o.signable(); err != nil {
		return empty, ErrInventoryConfirmation
	}
	raw, err := json.Marshal(proof)
	sum := sha256.Sum256(raw)
	if !request.Valid() || revision != request.ExpectedRevision+1 || err != nil || request.ObservationSHA256 != hex.EncodeToString(sum[:]) || request.Reference.Scope != o.Scope || request.Reference.Source != o.Source ||
		!o.FreshAt(now) || o.Snapshot.NativeVersion == "" {
		return empty, ErrInventoryConfirmation
	}
	hash, err := o.Snapshot.Hash()
	if err != nil || hash != o.SnapshotHash {
		return empty, ErrInventoryConfirmation
	}
	for _, item := range o.Snapshot.Interfaces {
		if item.InterfaceID != request.Reference.InterfaceID {
			continue
		}
		record := InventoryInterfaceConfirmation{SchemaVersion: InventoryInterfaceConfirmationVersion, Reference: request.Reference, AuthorityID: o.AuthorityID, AuthorityEpoch: o.AuthorityEpoch, AuthorityGeneration: o.AuthorityGeneration,
			Revision: revision, ActorID: actor, OperationID: request.OperationID, BootID: o.BootID, NativeConfigID: item.NativeConfigID, NativeVersion: o.Snapshot.NativeVersion, ObservationSHA256: request.ObservationSHA256, ObservationSequence: o.Sequence, SnapshotHash: o.SnapshotHash, ObservedAt: o.ObservedAt}
		if !record.Valid() {
			return empty, ErrInventoryConfirmation
		}
		return record, nil
	}
	return empty, ErrInventoryConfirmation
}

// AssessInventoryInterfaceIdentity consumes a verified current observation.
// A confirmed result is bounded to this observation's origin and boot; no
// local cache, name, MAC or a former confirmation can broaden that scope.
func AssessInventoryInterfaceIdentity(reference InventoryInterfaceReference, view InventoryObservationView, confirmation *InventoryInterfaceConfirmation, now time.Time) (InventoryInterfaceIdentityView, error) {
	result := InventoryInterfaceIdentityView{State: InventoryIdentityUnobserved, Confirmation: confirmation}
	if !reference.Valid() || confirmation != nil && (!confirmation.Valid() || confirmation.Reference != reference) {
		return InventoryInterfaceIdentityView{}, ErrInventoryConfirmation
	}
	if view.LastObservation == nil {
		if view.Freshness != InventoryUnknown {
			return InventoryInterfaceIdentityView{}, ErrInventoryConfirmation
		}
		return result, nil
	}
	o := view.LastObservation.Observation
	if _, err := o.signable(); err != nil {
		return InventoryInterfaceIdentityView{}, ErrInventoryConfirmation
	}
	hash, err := o.Snapshot.Hash()
	if err != nil || hash != o.SnapshotHash || o.Scope != reference.Scope || o.Source != reference.Source || view.Freshness != InventoryFresh && view.Freshness != InventoryStale {
		return InventoryInterfaceIdentityView{}, ErrInventoryConfirmation
	}
	if view.Freshness == InventoryStale || !o.FreshAt(now) {
		result.State = InventoryIdentityStale
		return result, nil
	}
	result.State = InventoryIdentityMissing
	for _, item := range o.Snapshot.Interfaces {
		if item.InterfaceID != reference.InterfaceID {
			continue
		}
		result.State = InventoryIdentityUnconfirmed
		if confirmation != nil && confirmation.AuthorityID == o.AuthorityID && confirmation.AuthorityEpoch == o.AuthorityEpoch && confirmation.AuthorityGeneration == o.AuthorityGeneration && confirmation.BootID == o.BootID &&
			confirmation.NativeConfigID == item.NativeConfigID && confirmation.NativeVersion == o.Snapshot.NativeVersion && confirmation.ObservationSequence <= o.Sequence {
			result.State = InventoryIdentityConfirmed
		}
		return result, nil
	}
	return result, nil
}
