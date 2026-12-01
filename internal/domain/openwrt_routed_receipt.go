package domain

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
)

const OpenWrtPolicyReceiptVersion = "switchyard.openwrt-policy-installation.v2"
const OpenWrtRoutedReceiptVersion = "switchyard.openwrt-routed-installation.v1"

var ErrOpenWrtRoutedReceipt = errors.New("invalid OpenWrt routed installation receipt")

type OpenWrtRoutedInstallation struct {
	SchemaVersion        string             `json:"schemaVersion"`
	AuthorityID          string             `json:"authorityId"`
	AuthorityGeneration  uint64             `json:"authorityGeneration"`
	Permit               InitialBlockPermit `json:"permit"`
	ForwardDigest        string             `json:"forwardSha256"`
	ClassifierDigest     string             `json:"classifierSha256"`
	DefinitionsDigest    string             `json:"definitionsSha256"`
	ForwardJumpDigest    string             `json:"forwardJumpSha256"`
	ClassifierJumpDigest string             `json:"classifierJumpSha256"`
	RoutingDigest        string             `json:"routingSha256"`
	ReplyDigest          string             `json:"replySha256"`
	ManagementDigest     string             `json:"managementPathSha256"`
}

type SignedOpenWrtRoutedInstallation struct {
	Installation OpenWrtRoutedInstallation `json:"installation"`
	Signature    string                    `json:"signature"`
}

func (i OpenWrtRoutedInstallation) Scope() NodeRecoveryScope {
	p := i.Permit
	return NodeRecoveryScope{TenantID: p.TenantID, NodeID: p.NodeID, NamespaceID: p.NamespaceID}
}

func (i OpenWrtRoutedInstallation) signable() ([]byte, error) {
	pair := i.SchemaVersion == OpenWrtRoutedReceiptVersion && i.Permit.Platform == InitialBlockOpenWrtRouted || i.SchemaVersion == OpenWrtPolicyReceiptVersion && i.Permit.Platform == InitialBlockOpenWrtPolicy
	if !pair || i.AuthorityID == "" || i.AuthorityGeneration == 0 ||
		!proofDigest(i.ForwardDigest) || !proofDigest(i.ClassifierDigest) || !proofDigest(i.DefinitionsDigest) ||
		!proofDigest(i.ForwardJumpDigest) || !proofDigest(i.ClassifierJumpDigest) || !proofDigest(i.RoutingDigest) ||
		!proofDigest(i.ReplyDigest) || !proofDigest(i.ManagementDigest) {
		return nil, ErrOpenWrtRoutedReceipt
	}
	return json.Marshal(i)
}

func SignOpenWrtRoutedInstallation(i OpenWrtRoutedInstallation, key ed25519.PrivateKey) (SignedOpenWrtRoutedInstallation, error) {
	var empty SignedOpenWrtRoutedInstallation
	if len(key) != ed25519.PrivateKeySize {
		return empty, ErrOpenWrtRoutedReceipt
	}
	raw, err := i.signable()
	if err != nil {
		return empty, err
	}
	return SignedOpenWrtRoutedInstallation{Installation: i, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, raw))}, nil
}

func (s SignedOpenWrtRoutedInstallation) Verify(authority string, signer NodeRecoverySigner) error {
	if s.Installation.AuthorityID != authority || signer.Scope != s.Installation.Scope() {
		return ErrOpenWrtRoutedReceipt
	}
	raw, err := s.Installation.signable()
	if err != nil || !verifyRoutedObservationSignature(raw, s.Signature, signer.PublicKey) {
		return ErrOpenWrtRoutedReceipt
	}
	return nil
}
