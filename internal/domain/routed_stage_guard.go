package domain

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
)

const RouteStageGuardObservationVersion = "switchyard.route-stage-guard-observation.v2"

// RouteStageGuardObservation proves that the successor's native chains
// continue to enforce the original protection at this ingress.
type RouteStageGuardObservation struct {
	SchemaVersion         string             `json:"schemaVersion"`
	Protection            RouteStageIdentity `json:"protection"`
	ProtectionDigest      string             `json:"protectionReceiptSha256"`
	Activation            RouteStageIdentity `json:"activation"`
	ActivationOperationID string             `json:"activationOperationId"`
	ActivationDigest      string             `json:"activationReceiptSha256"`
	ForwardingDigest      string             `json:"forwardingSha256"`
	ClassificationDigest  string             `json:"classificationSha256"`
	ObservedAt            string             `json:"observedAt"`
}

type SignedRouteStageGuardObservation struct {
	Observation RouteStageGuardObservation `json:"observation"`
	Signature   string                     `json:"signature"`
}

func (o RouteStageGuardObservation) Valid() bool {
	return o.SchemaVersion == RouteStageGuardObservationVersion &&
		o.Protection.Valid() && o.Protection.Stage == ProtectIngress && routeStageGuardPlatform(o.Protection.Platform) &&
		o.Activation.Valid() && o.Activation.Stage == ActivateIngress && o.Activation.Platform == o.Protection.Platform &&
		o.Protection.Scope == o.Activation.Scope && o.Protection.ProgramDigest == o.Activation.ProgramDigest &&
		o.Protection.StepID != o.Activation.StepID && validRouteStageText(o.ActivationOperationID) &&
		proofDigest(o.ProtectionDigest) && proofDigest(o.ActivationDigest) && proofDigest(o.ForwardingDigest) &&
		proofDigest(o.ClassificationDigest) && !routeStageTime(o.ObservedAt).IsZero()
}

func (o RouteStageGuardObservation) Matches(protection, activation SignedRouteStageReceipt, pin RouteStagePin) bool {
	hold, active := protection.Receipt.Permit, activation.Receipt.Permit
	holdDigest, holdErr := protection.Digest()
	activeDigest, activeErr := activation.Digest()
	return o.Valid() && holdErr == nil && activeErr == nil &&
		o.Protection == hold.Target && o.Activation == active.Target && o.ActivationOperationID == active.OperationID &&
		o.ProtectionDigest == holdDigest && o.ActivationDigest == activeDigest && hold.Assignment == active.Assignment &&
		(hold.Assignment.Fence == 1 && hold.Assignment.ExpectedRevision == 0 || hold.Assignment.PredecessorDigest != "") &&
		pin.Identity == hold.Target && pin.ReceiptDigest == holdDigest && pin.AttemptFence == hold.AttemptFence &&
		pin.AssignmentFence == hold.Assignment.Fence && routeStageTime(o.ObservedAt).After(routeStageTime(activation.Receipt.ObservedAt))
}

// LocalProtectionPin finds the exact guard the activation originally pinned.
func (p RouteStagePermit) LocalProtectionPin() (RouteStagePin, bool) {
	for _, pin := range p.Prerequisites {
		if pin.Identity.Scope == p.Target.Scope && pin.Identity.Stage == ProtectIngress {
			return pin, true
		}
	}
	return RouteStagePin{}, false
}

func SignRouteStageGuardObservation(o RouteStageGuardObservation, key ed25519.PrivateKey) (SignedRouteStageGuardObservation, error) {
	if !o.Valid() || len(key) != ed25519.PrivateKeySize {
		return SignedRouteStageGuardObservation{}, ErrRouteStageObservation
	}
	raw, err := json.Marshal(o)
	if err != nil {
		return SignedRouteStageGuardObservation{}, err
	}
	return SignedRouteStageGuardObservation{o, base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, raw))}, nil
}

func (s SignedRouteStageGuardObservation) Verify(signer NodeRecoverySigner) error {
	if !s.Observation.Valid() || signer.Scope != s.Observation.Protection.Scope {
		return ErrRouteStageObservation
	}
	raw, err := json.Marshal(s.Observation)
	if err != nil || !verifyRoutedObservationSignature(raw, s.Signature, signer.PublicKey) {
		return ErrRouteStageObservation
	}
	return nil
}
