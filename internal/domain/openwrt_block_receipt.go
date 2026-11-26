package domain

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
)

const OpenWrtBlockReceiptVersion = "switchyard.openwrt-block-installation.v1"

var ErrOpenWrtBlockReceipt = errors.New("OpenWrt block installation receipt is invalid or stale")

type OpenWrtBlockInstallation struct {
	SchemaVersion       string             `json:"schemaVersion"`
	AuthorityID         string             `json:"authorityId"`
	AuthorityGeneration uint64             `json:"authorityGeneration"`
	Permit              InitialBlockPermit `json:"permit"`
	ActiveChainDigest   string             `json:"activeChainSha256"`
	DefinitionsDigest   string             `json:"definitionsSha256"`
	ManagementDigest    string             `json:"managementPathSha256"`
}

type SignedOpenWrtBlockInstallation struct {
	Installation OpenWrtBlockInstallation `json:"installation"`
	Signature    string                   `json:"signature"`
}

func (i OpenWrtBlockInstallation) Scope() NodeRecoveryScope {
	p := i.Permit
	return NodeRecoveryScope{TenantID: p.TenantID, NodeID: p.NodeID, NamespaceID: p.NamespaceID}
}

func (i OpenWrtBlockInstallation) signable() ([]byte, error) {
	if i.SchemaVersion != OpenWrtBlockReceiptVersion || i.AuthorityID == "" || i.AuthorityGeneration == 0 || i.Permit.Platform != InitialBlockOpenWrtFW4 ||
		!proofDigest(i.ActiveChainDigest) || !proofDigest(i.DefinitionsDigest) || !proofDigest(i.ManagementDigest) {
		return nil, ErrOpenWrtBlockReceipt
	}
	return json.Marshal(i)
}

func SignOpenWrtBlockInstallation(i OpenWrtBlockInstallation, key ed25519.PrivateKey) (SignedOpenWrtBlockInstallation, error) {
	var empty SignedOpenWrtBlockInstallation
	if len(key) != ed25519.PrivateKeySize {
		return empty, ErrOpenWrtBlockReceipt
	}
	raw, err := i.signable()
	if err != nil {
		return empty, err
	}
	return SignedOpenWrtBlockInstallation{Installation: i, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, raw))}, nil
}

func (s SignedOpenWrtBlockInstallation) Verify(authority string, signer NodeRecoverySigner) error {
	if s.Installation.AuthorityID != authority || signer.Scope != s.Installation.Scope() {
		return ErrOpenWrtBlockReceipt
	}
	raw, err := s.Installation.signable()
	if err != nil || !verifyRoutedObservationSignature(raw, s.Signature, signer.PublicKey) {
		return ErrOpenWrtBlockReceipt
	}
	return nil
}
