package domain

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
)

const RouteStageConflictVersion = "switchyard.route-stage-conflict.v2"

var ErrRouteStageConflict = errors.New("native route stage conflict is invalid or stale")

// RouteStageConflict records native drift of an exact confirmed activation.
// Receipt identity remains immutable while its readiness is withdrawn.
type RouteStageConflict struct {
	SchemaVersion string             `json:"schemaVersion"`
	Target        RouteStageIdentity `json:"target"`
	OperationID   string             `json:"operationId"`
	ReceiptDigest string             `json:"receiptSha256"`
	NativeDigest  string             `json:"nativeConflictSha256"`
	Reason        string             `json:"reason"`
	ObservedAt    string             `json:"observedAt"`
}

type SignedRouteStageConflict struct {
	Observation RouteStageConflict `json:"observation"`
	Signature   string             `json:"signature"`
}

func (o RouteStageConflict) Valid() bool {
	if o.SchemaVersion != RouteStageConflictVersion || !o.Target.Valid() || o.Target.Stage != ActivateIngress ||
		!validRouteStageText(o.OperationID) || !proofDigest(o.ReceiptDigest) || !proofDigest(o.NativeDigest) ||
		routeStageTime(o.ObservedAt).IsZero() {
		return false
	}
	switch o.Target.Platform {
	case "opnsense":
		return o.Reason == OPNsenseConflictGateway || o.Reason == RoutedConflictDependency
	case "linux":
		return o.Reason == RoutedConflictOwnedChain || o.Reason == RoutedConflictAttachment || o.Reason == RoutedConflictDependency
	case "openwrt":
		return o.Reason == RoutedConflictOwnedChain
	default:
		return false
	}
}

func (o RouteStageConflict) Matches(proof SignedRouteStageReceipt) bool {
	r := proof.Receipt
	digest, err := proof.Digest()
	return err == nil && o.Target == r.Permit.Target && o.OperationID == r.Permit.OperationID &&
		o.ReceiptDigest == digest && routeStageTime(o.ObservedAt).After(routeStageTime(r.ObservedAt))
}

func SignRouteStageConflict(o RouteStageConflict, key ed25519.PrivateKey) (SignedRouteStageConflict, error) {
	var empty SignedRouteStageConflict
	if !o.Valid() || len(key) != ed25519.PrivateKeySize {
		return empty, ErrRouteStageConflict
	}
	data, err := json.Marshal(o)
	if err != nil {
		return empty, err
	}
	return SignedRouteStageConflict{Observation: o, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, data))}, nil
}

func (s SignedRouteStageConflict) Verify(signer NodeRecoverySigner) error {
	if !s.Observation.Valid() || signer.Scope != s.Observation.Target.Scope {
		return ErrRouteStageConflict
	}
	data, err := json.Marshal(s.Observation)
	if err != nil || !verifyRoutedObservationSignature(data, s.Signature, signer.PublicKey) {
		return ErrRouteStageConflict
	}
	return nil
}
