package domain

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
)

const RouteStageObservationVersion = "switchyard.route-stage-observation.v2"

var ErrRouteStageObservation = errors.New("native route stage observation is invalid or stale")

// RouteStageObservation renews only readiness for the exact native result
// whose signed receipt is referenced. It cannot authorize installation.
type RouteStageObservation struct {
	SchemaVersion     string             `json:"schemaVersion"`
	Target            RouteStageIdentity `json:"target"`
	OperationID       string             `json:"operationId"`
	ReceiptDigest     string             `json:"receiptSha256"`
	ObservationDigest string             `json:"observationSha256"`
	ObservedAt        string             `json:"observedAt"`
	GuardChangeFence  uint64             `json:"guardChangeFence,omitempty"`
	NativeGuardDigest string             `json:"nativeGuardSha256,omitempty"`
}

type SignedRouteStageObservation struct {
	Observation RouteStageObservation `json:"observation"`
	Signature   string                `json:"signature"`
}

func (s SignedRouteStageReceipt) Digest() (string, error) {
	raw, err := json.Marshal(s)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func (o RouteStageObservation) Valid() bool {
	return o.SchemaVersion == RouteStageObservationVersion && o.Target.Valid() && validRouteStageText(o.OperationID) &&
		proofDigest(o.ReceiptDigest) && proofDigest(o.ObservationDigest) && !routeStageTime(o.ObservedAt).IsZero() &&
		(o.GuardChangeFence == 0 && o.NativeGuardDigest == "" || o.GuardChangeFence > 0 && proofDigest(o.NativeGuardDigest))
}

func (o RouteStageObservation) Matches(proof SignedRouteStageReceipt) bool {
	r := proof.Receipt
	digest, err := proof.Digest()
	return err == nil && o.Target == r.Permit.Target && o.OperationID == r.Permit.OperationID &&
		o.ReceiptDigest == digest && o.ObservationDigest == r.ObservationDigest &&
		routeStageTime(o.ObservedAt).After(routeStageTime(r.ObservedAt))
}

func SignRouteStageObservation(o RouteStageObservation, key ed25519.PrivateKey) (SignedRouteStageObservation, error) {
	if !o.Valid() || len(key) != ed25519.PrivateKeySize {
		return SignedRouteStageObservation{}, ErrRouteStageObservation
	}
	data, err := json.Marshal(o)
	if err != nil {
		return SignedRouteStageObservation{}, err
	}
	return SignedRouteStageObservation{Observation: o, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, data))}, nil
}

func (s SignedRouteStageObservation) Verify(signer NodeRecoverySigner) error {
	if !s.Observation.Valid() || signer.Scope != s.Observation.Target.Scope {
		return ErrRouteStageObservation
	}
	data, err := json.Marshal(s.Observation)
	if err != nil || !verifyRoutedObservationSignature(data, s.Signature, signer.PublicKey) {
		return ErrRouteStageObservation
	}
	return nil
}
