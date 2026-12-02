package domain

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"
)

const OpenWrtPolicyReadinessVersion = "switchyard.openwrt-policy-readiness.v1"

var ErrOpenWrtPolicyReadiness = errors.New("invalid OpenWrt policy readiness")

type OpenWrtPolicyReadiness struct {
	SchemaVersion       string             `json:"schemaVersion"`
	AuthorityID         string             `json:"authorityId"`
	AuthorityGeneration uint64             `json:"authorityGeneration"`
	Permit              InitialBlockPermit `json:"permit"`
	ReceiptDigest       string             `json:"receiptSha256"`
	ObservedAt          string             `json:"observedAt"`
	Matched             bool               `json:"matched"`
}

type SignedOpenWrtPolicyReadiness struct {
	Observation OpenWrtPolicyReadiness `json:"observation"`
	Signature   string                 `json:"signature"`
}

func (o OpenWrtPolicyReadiness) Time() time.Time {
	at, err := time.Parse(time.RFC3339Nano, o.ObservedAt)
	if err != nil || at.UTC().Format(time.RFC3339Nano) != o.ObservedAt {
		return time.Time{}
	}
	return at
}

func (o OpenWrtPolicyReadiness) FreshAt(now time.Time) bool {
	at := o.Time()
	return !at.IsZero() && !at.After(now.Add(2*time.Second)) && at.Add(30*time.Second).After(now)
}

func (o OpenWrtPolicyReadiness) signable() ([]byte, error) {
	if o.SchemaVersion != OpenWrtPolicyReadinessVersion || o.AuthorityID == "" || o.AuthorityGeneration == 0 ||
		o.Permit.Platform != InitialBlockOpenWrtPolicy || o.Permit.OperationID == "" || o.Permit.TargetRevision == 0 ||
		!proofDigest(o.ReceiptDigest) || o.Time().IsZero() {
		return nil, ErrOpenWrtPolicyReadiness
	}
	return json.Marshal(o)
}

func SignOpenWrtPolicyReadiness(o OpenWrtPolicyReadiness, key ed25519.PrivateKey) (SignedOpenWrtPolicyReadiness, error) {
	raw, err := o.signable()
	if err != nil || len(key) != ed25519.PrivateKeySize {
		return SignedOpenWrtPolicyReadiness{}, ErrOpenWrtPolicyReadiness
	}
	return SignedOpenWrtPolicyReadiness{Observation: o, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, raw))}, nil
}

func (p SignedOpenWrtPolicyReadiness) Verify(authority string, signer NodeRecoverySigner) error {
	raw, err := p.Observation.signable()
	if err != nil || p.Observation.AuthorityID != authority || p.Observation.Permit.RecoveryScope() != signer.Scope ||
		!verifyRoutedObservationSignature(raw, p.Signature, signer.PublicKey) {
		return ErrOpenWrtPolicyReadiness
	}
	return nil
}
