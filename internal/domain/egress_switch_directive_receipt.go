package domain

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"time"
)

const (
	egressSwitchDirectiveReceiptContext = "switchyard.egress-switch-directive-receipt.v1\n"
	EgressSwitchDirectiveApplied        = "applied"
)

// EgressSwitchDirectiveReceipt confirms that the node persisted a directive.
type EgressSwitchDirectiveReceipt struct {
	OperationID string    `json:"operationId"`
	GroupID     string    `json:"groupId"`
	Version     uint64    `json:"version"`
	PlanHash    string    `json:"planHash"`
	Result      string    `json:"result"`
	ReceivedAt  time.Time `json:"receivedAt"`
}

type SignedEgressSwitchDirectiveReceipt struct {
	Receipt   EgressSwitchDirectiveReceipt `json:"receipt"`
	Signature string                       `json:"signature"`
}

func (r EgressSwitchDirectiveReceipt) signable() ([]byte, error) {
	_, offset := r.ReceivedAt.Zone()
	if !validEgressSwitchID(r.OperationID) || !isEgressGroupID(r.GroupID) ||
		r.Version == 0 || !proofDigest(r.PlanHash) || r.Result != EgressSwitchDirectiveApplied ||
		r.ReceivedAt.IsZero() || offset != 0 {
		return nil, ErrEgressSwitchDirective
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, ErrEgressSwitchDirective
	}
	return append([]byte(egressSwitchDirectiveReceiptContext), raw...), nil
}

func SignEgressSwitchDirectiveReceipt(r EgressSwitchDirectiveReceipt, key ed25519.PrivateKey) (SignedEgressSwitchDirectiveReceipt, error) {
	r.ReceivedAt = r.ReceivedAt.UTC()
	raw, err := r.signable()
	if err != nil || len(key) != ed25519.PrivateKeySize {
		return SignedEgressSwitchDirectiveReceipt{}, ErrEgressSwitchDirective
	}
	return SignedEgressSwitchDirectiveReceipt{
		Receipt: r, Signature: base64.RawStdEncoding.EncodeToString(ed25519.Sign(key, raw)),
	}, nil
}

// Verify binds the node's receipt to the authenticated scope and directive.
func (s SignedEgressSwitchDirectiveReceipt) Verify(d EgressSwitchGroupDirective, signer NodeRecoverySigner) error {
	r := s.Receipt
	if d.RecoveryScope() != signer.Scope || r.OperationID != d.OperationID ||
		r.GroupID != d.GroupID || r.Version != d.Version || r.PlanHash != d.PlanHash {
		return ErrEgressSwitchDirective
	}
	raw, err := r.signable()
	if err != nil {
		return err
	}
	pub, _, err := NodeRecoveryPublicKey(signer.PublicKey)
	if err != nil {
		return ErrEgressSwitchDirective
	}
	sig, err := base64.RawStdEncoding.DecodeString(s.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize ||
		base64.RawStdEncoding.EncodeToString(sig) != s.Signature || !ed25519.Verify(pub, raw, sig) {
		return ErrEgressSwitchDirective
	}
	return nil
}
