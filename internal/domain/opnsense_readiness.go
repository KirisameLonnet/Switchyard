package domain

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"
)

const OPNsenseReadinessVersion = "switchyard.opnsense-readiness.v1"
const OPNsenseReadinessLifetime = 30 * time.Second

var ErrOPNsenseReadiness = errors.New("OPNsense readiness observation is invalid or stale")

type OPNsenseReadiness struct {
	SchemaVersion    string             `json:"schemaVersion"`
	AuthorityID      string             `json:"authorityId"`
	Permit           OPNsensePlanPermit `json:"permit"`
	ReceiptDigest    string             `json:"receiptSha256"`
	RulesDigest      string             `json:"activeRulesSha256"`
	ManagementDigest string             `json:"managementPathSha256"`
	ObservedAt       string             `json:"observedAt"`
}

type SignedOPNsenseReadiness struct {
	Observation OPNsenseReadiness `json:"observation"`
	Signature   string            `json:"signature"`
}

func (o OPNsenseReadiness) Time() time.Time {
	return opnsenseObservationTime(o.ObservedAt)
}

func opnsenseObservationTime(observedAt string) time.Time {
	stamp, err := time.Parse(time.RFC3339Nano, observedAt)
	if err != nil || stamp.UTC().Format(time.RFC3339Nano) != observedAt {
		return time.Time{}
	}
	return stamp
}

func (o OPNsenseReadiness) FreshAt(now time.Time) bool {
	return freshOPNsenseObservation(o.Time(), now)
}

func freshOPNsenseObservation(stamp, now time.Time) bool {
	return !stamp.IsZero() && !stamp.After(now.Add(2*time.Second)) && stamp.Add(OPNsenseReadinessLifetime).After(now)
}

func (o OPNsenseReadiness) signable() ([]byte, error) {
	if o.SchemaVersion != OPNsenseReadinessVersion || o.AuthorityID == "" || o.Permit.OperationID == "" ||
		o.Permit.NodeFence == 0 || o.Permit.TargetRevision == 0 || !proofDigest(o.ReceiptDigest) ||
		!proofDigest(o.RulesDigest) || !proofDigest(o.ManagementDigest) || o.Time().IsZero() {
		return nil, ErrOPNsenseReadiness
	}
	return json.Marshal(o)
}

func SignOPNsenseReadiness(observation OPNsenseReadiness, key ed25519.PrivateKey) (SignedOPNsenseReadiness, error) {
	if len(key) != ed25519.PrivateKeySize {
		return SignedOPNsenseReadiness{}, ErrOPNsenseReadiness
	}
	raw, err := observation.signable()
	if err != nil {
		return SignedOPNsenseReadiness{}, err
	}
	return SignedOPNsenseReadiness{Observation: observation, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, raw))}, nil
}

func (s SignedOPNsenseReadiness) Verify(authority string, signer NodeRecoverySigner) error {
	if s.Observation.AuthorityID != authority || s.Observation.Permit.NodeRecoveryScope != signer.Scope {
		return ErrOPNsenseReadiness
	}
	raw, err := s.Observation.signable()
	if err != nil || !verifyRoutedObservationSignature(raw, s.Signature, signer.PublicKey) {
		return ErrOPNsenseReadiness
	}
	return nil
}
