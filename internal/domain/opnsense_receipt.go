package domain

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
)

const OPNsenseReceiptVersion = "switchyard.opnsense-installation-receipt.v1"

var ErrOPNsenseReceipt = errors.New("OPNsense installation receipt is invalid or stale")

type OPNsenseInstallation struct {
	SchemaVersion    string             `json:"schemaVersion"`
	AuthorityID      string             `json:"authorityId"`
	Permit           OPNsensePlanPermit `json:"permit"`
	RulesDigest      string             `json:"activeRulesSha256"`
	ManagementDigest string             `json:"managementPathSha256"`
}

type SignedOPNsenseInstallation struct {
	Installation OPNsenseInstallation `json:"installation"`
	Signature    string               `json:"signature"`
}

func (i OPNsenseInstallation) signable() ([]byte, error) {
	if i.SchemaVersion != OPNsenseReceiptVersion || i.AuthorityID == "" ||
		!proofDigest(i.RulesDigest) || !proofDigest(i.ManagementDigest) {
		return nil, ErrOPNsenseReceipt
	}
	return json.Marshal(i)
}

func SignOPNsenseInstallation(installation OPNsenseInstallation, key ed25519.PrivateKey) (SignedOPNsenseInstallation, error) {
	if len(key) != ed25519.PrivateKeySize {
		return SignedOPNsenseInstallation{}, ErrOPNsenseReceipt
	}
	raw, err := installation.signable()
	if err != nil {
		return SignedOPNsenseInstallation{}, err
	}
	return SignedOPNsenseInstallation{Installation: installation, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, raw))}, nil
}

func (s SignedOPNsenseInstallation) Verify(authority string, signer NodeRecoverySigner) error {
	if s.Installation.AuthorityID != authority || s.Installation.Permit.NodeRecoveryScope != signer.Scope {
		return ErrOPNsenseReceipt
	}
	raw, err := s.Installation.signable()
	if err != nil || !verifyRoutedObservationSignature(raw, s.Signature, signer.PublicKey) {
		return ErrOPNsenseReceipt
	}
	return nil
}
