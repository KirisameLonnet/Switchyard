package domain

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"time"
)

const RoleBindingObservationVersion = "switchyard.role-binding-observation.v1"
const RoleBindingObservationMaxAge = 30 * time.Second
const RoleBindingObservationFutureSkew = 2 * time.Second

type RoleBindingObservationState string

const (
	RoleBindingNativeMatched    RoleBindingObservationState = "matched"
	RoleBindingNativeConflicted RoleBindingObservationState = "conflicted"
	RoleBindingNativeUnknown    RoleBindingObservationState = "unknown"
)

// An observation refers to the entire immutable installation receipt. It
// renews native readback only and never authorizes installation or changes
// the original receipt's revision, scope, authority or content.
type RoleBindingObservation struct {
	SchemaVersion string                        `json:"schemaVersion"`
	Installation  SignedRoleBindingInstallation `json:"installation"`
	State         RoleBindingObservationState   `json:"state"`
	NativeDigest  string                        `json:"nativeDigest"`
	ObservedAt    string                        `json:"observedAt"`
}

type SignedRoleBindingObservation struct {
	Observation RoleBindingObservation `json:"observation"`
	Signature   string                 `json:"signature"`
}

func (r SignedRoleBindingInstallation) Digest() string {
	raw, _ := json.Marshal(r)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (o RoleBindingObservation) Valid() bool {
	at, err := time.Parse(time.RFC3339Nano, o.ObservedAt)
	if o.SchemaVersion != RoleBindingObservationVersion || !o.Installation.Installation.Permit.Valid() ||
		err != nil || at.UTC().Format(time.RFC3339Nano) != o.ObservedAt {
		return false
	}
	switch o.State {
	case RoleBindingNativeMatched:
		return proofDigest(o.NativeDigest) && o.NativeDigest == o.Installation.Installation.ObservedDigest
	case RoleBindingNativeConflicted:
		return proofDigest(o.NativeDigest) && o.NativeDigest != o.Installation.Installation.ObservedDigest
	case RoleBindingNativeUnknown:
		return o.NativeDigest == ""
	default:
		return false
	}
}

func SignRoleBindingObservation(o RoleBindingObservation, key ed25519.PrivateKey) (SignedRoleBindingObservation, error) {
	if !o.Valid() || len(key) != ed25519.PrivateKeySize {
		return SignedRoleBindingObservation{}, ErrRoleBindingInstallation
	}
	raw, err := json.Marshal(o)
	if err != nil {
		return SignedRoleBindingObservation{}, err
	}
	return SignedRoleBindingObservation{Observation: o, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, raw))}, nil
}

func (s SignedRoleBindingObservation) Verify(authority string, signer NodeRecoverySigner) error {
	o := s.Observation
	if !o.Valid() || o.Installation.Verify(authority, signer) != nil {
		return ErrRoleBindingInstallation
	}
	raw, err := json.Marshal(o)
	if err != nil || !verifyRoutedObservationSignature(raw, s.Signature, signer.PublicKey) {
		return ErrRoleBindingInstallation
	}
	return nil
}

type RoleBindingWorkPhase string

const (
	RoleBindingWorkUnknown    RoleBindingWorkPhase = "unknown"
	RoleBindingWorkAwaiting   RoleBindingWorkPhase = "awaiting"
	RoleBindingWorkConfirmed  RoleBindingWorkPhase = "confirmed"
	RoleBindingWorkSuperseded RoleBindingWorkPhase = "superseded"
)

type RoleBindingNativeHealth string

const (
	RoleBindingHealthUnobserved RoleBindingNativeHealth = "unobserved"
	RoleBindingHealthFresh      RoleBindingNativeHealth = "fresh"
	RoleBindingHealthStale      RoleBindingNativeHealth = "stale"
	RoleBindingHealthConflicted RoleBindingNativeHealth = "conflicted"
	RoleBindingHealthUnknown    RoleBindingNativeHealth = "unknown"
)

type RoleBindingWorkStatus struct {
	Phase             RoleBindingWorkPhase
	DesiredRevision   uint64
	AssignedRevision  uint64
	ConfirmedRevision uint64
	NodeID            string
	NamespaceID       string
	ObservedDigest    string
	ReceiptDigest     string
	NativeHealth      RoleBindingNativeHealth
	NativeObservedAt  string
	NativeDigest      string
}
