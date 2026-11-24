package domain

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
)

const NodeTakeoverVersion = "switchyard.node-takeover.v1"

type NodeTakeoverChallenge struct {
	Version            string                  `json:"schemaVersion"`
	AuthorityID        string                  `json:"authorityId"`
	PreviousHeadDigest string                  `json:"previousIssuedHeadSha256"`
	PreviousGeneration uint64                  `json:"previousGeneration"`
	NextEpoch          string                  `json:"nextEpoch"`
	NextGeneration     uint64                  `json:"nextGeneration"`
	Nonce              string                  `json:"nonce"`
	ReservationDigest  string                  `json:"reservationSha256"`
	StagedIntentDigest string                  `json:"stagedIntentSha256"`
	IntentRoot         string                  `json:"intentRoot"`
	IntentClusterID    uint64                  `json:"intentClusterId"`
	PeerKeysDigest     string                  `json:"intentServerKeysSha256"`
	Source             NodeRecoveryMeasurement `json:"source"`
}

func (c NodeTakeoverChallenge) Validate() error {
	if c.Version != NodeTakeoverVersion || c.AuthorityID == "" || c.AuthorityID != c.Source.Challenge.AuthorityID ||
		c.PreviousGeneration == 0 || c.NextGeneration == 0 || c.NextGeneration != c.PreviousGeneration+1 ||
		c.NextEpoch == "" || c.NextEpoch == c.Source.Challenge.Permit.Epoch || c.Source.Challenge.Permit.Epoch == "" ||
		c.IntentRoot == "" || c.IntentClusterID == 0 || !proofDigest(c.PreviousHeadDigest) || !proofDigest(c.Nonce) ||
		!proofDigest(c.ReservationDigest) || !proofDigest(c.StagedIntentDigest) || !proofDigest(c.PeerKeysDigest) {
		return ErrNodeRecoveryProof
	}
	_, err := c.Source.signable()
	return err
}

type NodeTakeoverMeasurement struct {
	Challenge      NodeTakeoverChallenge `json:"challenge"`
	ObservedDigest string                `json:"observedDigest"`
}

type SignedNodeTakeover struct {
	Measurement NodeTakeoverMeasurement `json:"measurement"`
	Signature   string                  `json:"signature"`
}

func SignNodeTakeover(measurement NodeTakeoverMeasurement, key ed25519.PrivateKey) (SignedNodeTakeover, error) {
	if len(key) != ed25519.PrivateKeySize {
		return SignedNodeTakeover{}, ErrNodeRecoveryProof
	}
	publicKey := key.Public().(ed25519.PublicKey)
	digest := sha256.Sum256(publicKey)
	if hex.EncodeToString(digest[:]) != measurement.Challenge.Source.Challenge.SignerDigest {
		return SignedNodeTakeover{}, ErrNodeRecoveryProof
	}
	raw, err := measurement.signable()
	if err != nil {
		return SignedNodeTakeover{}, err
	}
	return SignedNodeTakeover{Measurement: measurement, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, raw))}, nil
}

func (s SignedNodeTakeover) Verify(challenge NodeTakeoverChallenge, signer NodeRecoverySigner) error {
	if s.Measurement.Challenge != challenge || challenge.Source.Challenge.Permit.RecoveryScope() != signer.Scope {
		return ErrNodeRecoveryProof
	}
	key, digest, err := NodeRecoveryPublicKey(signer.PublicKey)
	if err != nil || digest != challenge.Source.Challenge.SignerDigest {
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

func (m NodeTakeoverMeasurement) signable() ([]byte, error) {
	if m.Challenge.Validate() != nil || m.ObservedDigest != m.Challenge.Source.ObservedDigest {
		return nil, ErrNodeRecoveryProof
	}
	return json.Marshal(m)
}
