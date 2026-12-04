package domain

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"
)

const DevicePolicyTargetChallengeLifetime = 90 * time.Second
const DevicePolicyTargetProofLimit = 192 << 10

var ErrDevicePolicyTargetProof = errors.New("invalid signed device policy target registration")

type DevicePolicyTargetChallenge struct {
	ID         string                      `json:"id"`
	Scope      NodeRecoveryScope           `json:"scope"`
	ResourceID string                      `json:"resourceId"`
	Authority  IdentityAuthority           `json:"authority"`
	IssuedAt   time.Time                   `json:"issuedAt"`
	ExpiresAt  time.Time                   `json:"expiresAt"`
	Admission  *PolicyPreparationAdmission `json:"admission,omitempty"`
}

func (c DevicePolicyTargetChallenge) Valid() bool {
	return proofDigest(c.ID) && (InventoryObservationScope{NodeRecoveryScope: c.Scope, IngressPointID: "device-policy-target"}).Valid() &&
		ValidPolicyPackageScope(c.Scope.TenantID, c.ResourceID) && inventoryID(c.Authority.ID) && inventoryID(c.Authority.Epoch) &&
		c.Authority.Generation > 0 && !c.IssuedAt.IsZero() && c.ExpiresAt.Equal(c.IssuedAt.Add(DevicePolicyTargetChallengeLifetime)) &&
		(c.Admission == nil || c.Admission.ValidFor(c.Scope) && c.Admission.Authority == c.Authority)
}

func (c DevicePolicyTargetChallenge) LiveAt(now time.Time) bool {
	return c.Valid() && !now.Before(c.IssuedAt.Add(-2*time.Second)) && now.Before(c.ExpiresAt)
}

type DevicePolicyTargetResult struct {
	Challenge      DevicePolicyTargetChallenge `json:"challenge"`
	ObservedAt     time.Time                   `json:"observedAt"`
	OPNsense       *OPNsensePolicyPreparation  `json:"opnsense,omitempty"`
	OpenWrt        json.RawMessage             `json:"openWrt,omitempty"`
	FailureCode    string                      `json:"failureCode,omitempty"`
	Linux          json.RawMessage             `json:"linux,omitempty"`
	FailureSummary string                      `json:"failureSummary,omitempty"`
}

type SignedDevicePolicyTargetResult struct {
	Result    DevicePolicyTargetResult `json:"result"`
	Signature string                   `json:"signature"`
}

func (r DevicePolicyTargetResult) signable() ([]byte, error) {
	var platform NodeEnrollmentPlatform
	count := 0
	if len(r.OpenWrt) != 0 {
		platform, count = NodeEnrollmentOpenWrt, count+1
	}
	if r.OPNsense != nil {
		platform, count = NodeEnrollmentOPNsense, count+1
	}
	if len(r.Linux) != 0 {
		platform, count = NodeEnrollmentLinux, count+1
	}
	if !r.Challenge.LiveAt(r.ObservedAt) || count > 1 || (count == 1) != (r.FailureCode == "") ||
		!r.validFailure() ||
		count == 1 && r.Challenge.Admission != nil && r.Challenge.Admission.Platform != platform {
		return nil, ErrDevicePolicyTargetProof
	}
	raw, err := json.Marshal(r)
	if err != nil || len(raw) >= DevicePolicyTargetProofLimit {
		return nil, ErrDevicePolicyTargetProof
	}
	return append([]byte("switchyard.device-policy-target.v1\x00"), raw...), nil
}

func (r DevicePolicyTargetResult) validFailure() bool {
	switch r.FailureCode {
	case "", "occupied", "unsupported":
		return r.FailureSummary == ""
	default:
		expected := OpenWrtTargetFailureSummary(r.FailureCode)
		return expected != "" && r.FailureSummary == expected &&
			(r.Challenge.Admission == nil || r.Challenge.Admission.Platform == NodeEnrollmentOpenWrt)
	}
}

func SignDevicePolicyTargetResult(result DevicePolicyTargetResult, key ed25519.PrivateKey) (SignedDevicePolicyTargetResult, error) {
	raw, err := result.signable()
	if err != nil || len(key) != ed25519.PrivateKeySize {
		return SignedDevicePolicyTargetResult{}, ErrDevicePolicyTargetProof
	}
	return SignedDevicePolicyTargetResult{Result: result, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, raw))}, nil
}

func (p SignedDevicePolicyTargetResult) Verify(challenge DevicePolicyTargetChallenge, signer NodeRecoverySigner) bool {
	raw, err := p.Result.signable()
	c := p.Result.Challenge
	sameAdmission := challenge.Admission == nil && c.Admission == nil ||
		challenge.Admission != nil && c.Admission != nil && *challenge.Admission == *c.Admission
	return err == nil && challenge.ID == c.ID && challenge.Scope == c.Scope && challenge.ResourceID == c.ResourceID && challenge.Authority == c.Authority &&
		challenge.IssuedAt.Equal(c.IssuedAt) && challenge.ExpiresAt.Equal(c.ExpiresAt) && sameAdmission && signer.Scope == challenge.Scope &&
		verifyRoutedObservationSignature(raw, p.Signature, signer.PublicKey)
}
