package domain

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
)

const RoutedReceiptVersion = "switchyard.routed-installation-receipt.v1"

var ErrRoutedReceipt = errors.New("routed installation receipt is invalid or stale")

// RoutedInstallation binds the native readback of an installed program to the
// exact scoped permit that was used while holding the node's execution lock.
type RoutedInstallation struct {
	SchemaVersion    string           `json:"schemaVersion"`
	AuthorityID      string           `json:"authorityId"`
	Permit           RoutedPlanPermit `json:"permit"`
	GuardDigest      string           `json:"guardDigest"`
	ClassifierDigest string           `json:"classifierDigest"`
	RouteDigest      string           `json:"routeObservationSha256"`
}

type SignedRoutedInstallation struct {
	Installation RoutedInstallation `json:"installation"`
	Signature    string             `json:"signature"`
}

func (p RoutedPlanPermit) RecoveryScope() NodeRecoveryScope {
	return NodeRecoveryScope{TenantID: p.TenantID, NodeID: p.NodeID, NamespaceID: p.NamespaceID}
}

func (i RoutedInstallation) signable() ([]byte, error) {
	if i.SchemaVersion != RoutedReceiptVersion || i.AuthorityID == "" || !proofDigest(i.GuardDigest) ||
		!proofDigest(i.ClassifierDigest) || !proofDigest(i.RouteDigest) {
		return nil, ErrRoutedReceipt
	}
	return json.Marshal(i)
}

func SignRoutedInstallation(installation RoutedInstallation, key ed25519.PrivateKey) (SignedRoutedInstallation, error) {
	if len(key) != ed25519.PrivateKeySize {
		return SignedRoutedInstallation{}, ErrRoutedReceipt
	}
	raw, err := installation.signable()
	if err != nil {
		return SignedRoutedInstallation{}, err
	}
	return SignedRoutedInstallation{Installation: installation, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, raw))}, nil
}

func (s SignedRoutedInstallation) Verify(authority string, signer NodeRecoverySigner) error {
	if s.Installation.AuthorityID != authority || s.Installation.Permit.RecoveryScope() != signer.Scope {
		return ErrRoutedReceipt
	}
	raw, err := s.Installation.signable()
	if err != nil || !verifyRoutedObservationSignature(raw, s.Signature, signer.PublicKey) {
		return ErrRoutedReceipt
	}
	return nil
}

func verifyRoutedObservationSignature(raw []byte, encodedSignature, encodedKey string) bool {
	key, _, keyErr := NodeRecoveryPublicKey(encodedKey)
	signature, sigErr := base64.RawURLEncoding.DecodeString(encodedSignature)
	return keyErr == nil && sigErr == nil && len(signature) == ed25519.SignatureSize &&
		base64.RawURLEncoding.EncodeToString(signature) == encodedSignature && ed25519.Verify(key, raw, signature)
}
