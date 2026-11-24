package domain

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
)

const NodeRecoveryProofVersion = "switchyard.node-recovery-proof.v1"

type NodeRecoveryScope struct {
	TenantID    string `json:"tenantId"`
	NodeID      string `json:"nodeId"`
	NamespaceID string `json:"namespaceId"`
}

func (p InitialBlockPermit) RecoveryScope() NodeRecoveryScope {
	return NodeRecoveryScope{TenantID: p.TenantID, NodeID: p.NodeID, NamespaceID: p.NamespaceID}
}

type NodeRecoverySigner struct {
	Scope     NodeRecoveryScope `json:"scope"`
	PublicKey string            `json:"ed25519PublicKey"`
}

type NodeRecoveryChallenge struct {
	Version          string             `json:"schemaVersion"`
	AuthorityID      string             `json:"authorityId"`
	RecoveryID       string             `json:"recoveryId"`
	Nonce            string             `json:"nonce"`
	CheckpointDigest string             `json:"checkpointSha256"`
	Permit           InitialBlockPermit `json:"permit"`
	SignerDigest     string             `json:"signerSha256"`
}

type NodeRecoveryMeasurement struct {
	Challenge      NodeRecoveryChallenge `json:"challenge"`
	ObservedDigest string                `json:"observedDigest"`
}

type SignedNodeRecovery struct {
	Measurement NodeRecoveryMeasurement `json:"measurement"`
	Signature   string                  `json:"signature"`
}

var ErrNodeRecoveryProof = errors.New("node recovery proof is invalid")

func NodeRecoveryPublicKey(encoded string) (ed25519.PublicKey, string, error) {
	bytes, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(bytes) != ed25519.PublicKeySize || base64.RawURLEncoding.EncodeToString(bytes) != encoded {
		return nil, "", ErrNodeRecoveryProof
	}
	digest := sha256.Sum256(bytes)
	return ed25519.PublicKey(bytes), hex.EncodeToString(digest[:]), nil
}

func SignNodeRecovery(measurement NodeRecoveryMeasurement, key ed25519.PrivateKey) (SignedNodeRecovery, error) {
	empty := SignedNodeRecovery{}
	if len(key) != ed25519.PrivateKeySize {
		return empty, ErrNodeRecoveryProof
	}
	publicKey := key.Public().(ed25519.PublicKey)
	digest := sha256.Sum256(publicKey)
	if hex.EncodeToString(digest[:]) != measurement.Challenge.SignerDigest {
		return empty, ErrNodeRecoveryProof
	}
	raw, err := measurement.signable()
	if err != nil {
		return empty, err
	}
	return SignedNodeRecovery{Measurement: measurement,
		Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, raw))}, nil
}

func (s SignedNodeRecovery) Verify(challenge NodeRecoveryChallenge, signer NodeRecoverySigner) error {
	if s.Measurement.Challenge != challenge || challenge.Permit.RecoveryScope() != signer.Scope {
		return ErrNodeRecoveryProof
	}
	key, digest, err := NodeRecoveryPublicKey(signer.PublicKey)
	if err != nil || digest != challenge.SignerDigest {
		return ErrNodeRecoveryProof
	}
	signature, err := base64.RawURLEncoding.DecodeString(s.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize || base64.RawURLEncoding.EncodeToString(signature) != s.Signature {
		return ErrNodeRecoveryProof
	}
	raw, err := s.Measurement.signable()
	if err != nil || !ed25519.Verify(key, raw, signature) {
		return ErrNodeRecoveryProof
	}
	return nil
}

func (m NodeRecoveryMeasurement) signable() ([]byte, error) {
	if m.Challenge.Version != NodeRecoveryProofVersion || !proofDigest(m.Challenge.Nonce) ||
		!proofDigest(m.Challenge.CheckpointDigest) || !proofDigest(m.Challenge.SignerDigest) || !proofDigest(m.ObservedDigest) {
		return nil, ErrNodeRecoveryProof
	}
	return json.Marshal(m)
}

func proofDigest(value string) bool {
	if len(value) != sha256.Size*2 || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}
