package domain

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
)

const RoutedConflictVersion = "switchyard.routed-conflict-observation.v1"

const (
	RoutedConflictOwnedChain = "nftables-owned-chain-changed"
	RoutedConflictAttachment = "nftables-attachment-changed"
	RoutedConflictDependency = "routed-dependency-held"
)

var ErrRoutedConflictProof = errors.New("routed conflict observation is invalid or stale")

func ValidRoutedConflictReason(reason string) bool {
	return reason == RoutedConflictOwnedChain || reason == RoutedConflictAttachment || reason == RoutedConflictDependency
}

// RoutedConflictObservation withdraws readiness for precisely one signed
// installation without modifying its immutable measurement or revision.
type RoutedConflictObservation struct {
	SchemaVersion string           `json:"schemaVersion"`
	AuthorityID   string           `json:"authorityId"`
	Permit        RoutedPlanPermit `json:"permit"`
	ReceiptDigest string           `json:"receiptSha256"`
	NativeDigest  string           `json:"nativeConflictSha256"`
	Reason        string           `json:"reason"`
}

type SignedRoutedConflict struct {
	Observation RoutedConflictObservation `json:"observation"`
	Signature   string                    `json:"signature"`
}

func (o RoutedConflictObservation) signable() ([]byte, error) {
	if o.SchemaVersion != RoutedConflictVersion || o.AuthorityID == "" || o.Permit.OperationID == "" ||
		o.Permit.NodeFence == 0 || o.Permit.TargetRevision == 0 || !proofDigest(o.ReceiptDigest) || !proofDigest(o.NativeDigest) ||
		!ValidRoutedConflictReason(o.Reason) {
		return nil, ErrRoutedConflictProof
	}
	return json.Marshal(o)
}

func SignRoutedConflict(observation RoutedConflictObservation, key ed25519.PrivateKey) (SignedRoutedConflict, error) {
	if len(key) != ed25519.PrivateKeySize {
		return SignedRoutedConflict{}, ErrRoutedConflictProof
	}
	raw, err := observation.signable()
	if err != nil {
		return SignedRoutedConflict{}, err
	}
	return SignedRoutedConflict{Observation: observation, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, raw))}, nil
}

func (s SignedRoutedConflict) Verify(authority string, signer NodeRecoverySigner) error {
	if s.Observation.AuthorityID != authority || s.Observation.Permit.RecoveryScope() != signer.Scope {
		return ErrRoutedConflictProof
	}
	raw, err := s.Observation.signable()
	if err != nil || !verifyRoutedObservationSignature(raw, s.Signature, signer.PublicKey) {
		return ErrRoutedConflictProof
	}
	return nil
}
