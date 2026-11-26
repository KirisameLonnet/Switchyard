package domain

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"
)

const OPNsenseConflictVersion = "switchyard.opnsense-conflict.v1"
const OPNsenseConflictGateway = "opnsense-owned-gateway-changed"

var ErrOPNsenseConflict = errors.New("OPNsense native conflict observation is invalid or stale")

type OPNsenseConflict struct {
	SchemaVersion string             `json:"schemaVersion"`
	AuthorityID   string             `json:"authorityId"`
	Permit        OPNsensePlanPermit `json:"permit"`
	ReceiptDigest string             `json:"receiptSha256"`
	NativeDigest  string             `json:"nativeConflictSha256"`
	Reason        string             `json:"reason"`
	ObservedAt    string             `json:"observedAt"`
}

type SignedOPNsenseConflict struct {
	Observation OPNsenseConflict `json:"observation"`
	Signature   string           `json:"signature"`
}

func (o OPNsenseConflict) Time() time.Time { return opnsenseObservationTime(o.ObservedAt) }

func (o OPNsenseConflict) FreshAt(now time.Time) bool { return freshOPNsenseObservation(o.Time(), now) }

func (o OPNsenseConflict) signable() ([]byte, error) {
	if o.SchemaVersion != OPNsenseConflictVersion || o.AuthorityID == "" || o.Permit.OperationID == "" ||
		o.Permit.NodeFence == 0 || o.Permit.TargetRevision == 0 || !proofDigest(o.ReceiptDigest) ||
		!proofDigest(o.NativeDigest) || o.Reason != OPNsenseConflictGateway || o.Time().IsZero() {
		return nil, ErrOPNsenseConflict
	}
	return json.Marshal(o)
}

func SignOPNsenseConflict(observation OPNsenseConflict, key ed25519.PrivateKey) (SignedOPNsenseConflict, error) {
	var empty SignedOPNsenseConflict
	if len(key) != ed25519.PrivateKeySize {
		return empty, ErrOPNsenseConflict
	}
	raw, err := observation.signable()
	if err != nil {
		return empty, err
	}
	return SignedOPNsenseConflict{Observation: observation, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, raw))}, nil
}

func (s SignedOPNsenseConflict) Verify(authority string, signer NodeRecoverySigner) error {
	if s.Observation.AuthorityID != authority || s.Observation.Permit.NodeRecoveryScope != signer.Scope {
		return ErrOPNsenseConflict
	}
	raw, err := s.Observation.signable()
	if err != nil || !verifyRoutedObservationSignature(raw, s.Signature, signer.PublicKey) {
		return ErrOPNsenseConflict
	}
	return nil
}
