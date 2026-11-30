package domain

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
)

const RouteRecoveryChallengeVersion = "switchyard.route-recovery-challenge.v1"
const RouteRecoveryMeasurementVersion = "switchyard.route-recovery-measurement.v1"

// RouteRecoveryChallenge identifies installed history, never a new native
// operation. Its nonce belongs to one independently sealed recovery round.
type RouteRecoveryChallenge struct {
	Version          string                  `json:"schemaVersion"`
	AuthorityID      string                  `json:"authorityId"`
	Epoch            string                  `json:"authorityEpoch"`
	Generation       uint64                  `json:"authorityGeneration"`
	RecoveryID       string                  `json:"recoveryId"`
	IntentRoot       string                  `json:"intentRoot"`
	IntentClusterID  uint64                  `json:"intentClusterId"`
	HeadDigest       string                  `json:"issuedHeadSha256"`
	CheckpointDigest string                  `json:"checkpointSha256"`
	Nonce            string                  `json:"nonce"`
	SignerDigest     string                  `json:"signerSha256"`
	Activation       SignedRouteStageReceipt `json:"activation"`
}

func (c RouteRecoveryChallenge) Validate(signer NodeRecoverySigner) error {
	p := c.Activation.Receipt.Permit
	_, digest, err := NodeRecoveryPublicKey(signer.PublicKey)
	if err != nil || digest != c.SignerDigest || !validRouteStageText(c.RecoveryID) || !validRouteStageText(c.IntentRoot) ||
		c.Version != RouteRecoveryChallengeVersion || c.IntentClusterID == 0 ||
		!proofDigest(c.HeadDigest) || !proofDigest(c.CheckpointDigest) || !proofDigest(c.Nonce) ||
		c.AuthorityID != p.Assignment.AuthorityID || c.Epoch != p.Assignment.Epoch || c.Generation != p.Assignment.AuthorityGeneration ||
		p.Target.Stage != ActivateIngress || c.Activation.Verify(p, signer) != nil {
		return ErrNodeRecoveryProof
	}
	return nil
}

func (c RouteRecoveryChallenge) Equal(other RouteRecoveryChallenge) bool {
	left, err := json.Marshal(c)
	right, otherErr := json.Marshal(other)
	return err == nil && otherErr == nil && string(left) == string(right)
}

// A platform executor may sign only after observing this exact installed
// checkpoint under its native execution lock. A historical signature alone
// cannot establish the current platform state.
type RouteRecoveryMeasurement struct {
	Version           string                 `json:"schemaVersion"`
	Challenge         RouteRecoveryChallenge `json:"challenge"`
	ObservedAt        string                 `json:"observedAt"`
	ObservationDigest string                 `json:"observationSha256"`
	JournalDigest     string                 `json:"journalSha256"`
}

type SignedRouteRecovery struct {
	Measurement RouteRecoveryMeasurement `json:"measurement"`
	Signature   string                   `json:"signature"`
}

func (m RouteRecoveryMeasurement) signable(signer NodeRecoverySigner) ([]byte, error) {
	source := m.Challenge.Activation.Receipt
	if m.Version != RouteRecoveryMeasurementVersion || m.Challenge.Validate(signer) != nil ||
		!routeStageTime(m.ObservedAt).After(routeStageTime(source.ObservedAt)) ||
		m.ObservationDigest != source.ObservationDigest || m.JournalDigest != source.JournalDigest {
		return nil, ErrNodeRecoveryProof
	}
	return json.Marshal(m)
}

func SignRouteRecovery(m RouteRecoveryMeasurement, key ed25519.PrivateKey) (SignedRouteRecovery, error) {
	if len(key) != ed25519.PrivateKeySize {
		return SignedRouteRecovery{}, ErrNodeRecoveryProof
	}
	signer := NodeRecoverySigner{Scope: m.Challenge.Activation.Receipt.Permit.Target.Scope,
		PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	raw, err := m.signable(signer)
	if err != nil {
		return SignedRouteRecovery{}, err
	}
	return SignedRouteRecovery{Measurement: m, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, raw))}, nil
}

func (s SignedRouteRecovery) Verify(challenge RouteRecoveryChallenge, signer NodeRecoverySigner) error {
	if !s.Measurement.Challenge.Equal(challenge) {
		return ErrNodeRecoveryProof
	}
	raw, err := s.Measurement.signable(signer)
	if err != nil || !verifyRoutedObservationSignature(raw, s.Signature, signer.PublicKey) {
		return ErrNodeRecoveryProof
	}
	return nil
}
