package domain

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"time"
)

const pfScopeRetirementPermitVersion = "switchyard.pf-retirement-peer-permit.v1"

const PFScopeRetirementPeerPermitLifetime = time.Minute

type PFScopeRetirementPeerPhase string

const (
	PFScopeRetirementProtect  PFScopeRetirementPeerPhase = "protect"
	PFScopeRetirementWithdraw PFScopeRetirementPeerPhase = "withdraw"
)

type PFScopeRetirementPeerPermit struct {
	Version          string                     `json:"schemaVersion"`
	WorkID           string                     `json:"workId"`
	Peer             NodeRecoveryScope          `json:"peer"`
	AuthorityID      string                     `json:"authorityId"`
	Epoch            string                     `json:"epoch"`
	Generation       uint64                     `json:"authorityGeneration"`
	PeerFence        uint64                     `json:"peerFence"`
	Phase            PFScopeRetirementPeerPhase `json:"phase"`
	ActivationDigest string                     `json:"activationReceiptSha256"`
	ProtectionDigest string                     `json:"protectionReceiptSha256,omitempty"`
	ProgramDigest    string                     `json:"definitionsSha256"`
	IssuedAt         string                     `json:"issuedAt"`
	ExpiresAt        string                     `json:"expiresAt"`
}

// PFScopeRetirementSuccessor carries only the online peer's proofs. The old
// PF's activation and the administrator declaration convey no native rights.
type PFScopeRetirementSuccessor struct {
	WorkID     string                              `json:"workId"`
	Retired    NodeRecoveryScope                   `json:"retired"`
	Peer       PFScopeRetirementPeer               `json:"peer"`
	Protection SignedPFScopeRetirementPeerReadback `json:"protection"`
	Withdrawal SignedPFScopeRetirementPeerReadback `json:"withdrawal"`
}

func (s PFScopeRetirementSuccessor) Verify(workID string, scope NodeRecoveryScope, old SignedRouteStageReceipt, signer NodeRecoverySigner) error {
	p := old.Receipt.Permit
	if s.WorkID != workID || s.Peer.Scope != scope || signer.Scope != scope || p.Target.Scope != scope ||
		!ValidNodeRetirementScope(s.Retired) || s.Retired.TenantID != scope.TenantID || s.Retired == scope ||
		p.Target.Platform != "openwrt" || p.Target.Stage != ActivateIngress || s.Peer.Activation == nil || old.Verify(p, signer) != nil {
		return ErrRouteStageReceipt
	}
	digest, err := old.Digest()
	peerDigest, peerErr := s.Peer.Activation.Digest()
	if err != nil || peerErr != nil || digest != peerDigest {
		return ErrRouteStageReceipt
	}
	protectAt := routeStageTime(s.Protection.Readback.Permit.IssuedAt)
	protect := NewPFScopeRetirementPeerPermit(workID, p, PFScopeRetirementProtect, digest, "", s.Peer.ProtectionDigest, protectAt)
	if protectAt.IsZero() || s.Protection.Verify(protect, signer) != nil {
		return ErrRouteStageReceipt
	}
	raw, err := json.Marshal(s.Protection)
	if err != nil {
		return ErrRouteStageReceipt
	}
	protection := sha256.Sum256(raw)
	withdrawAt := routeStageTime(s.Withdrawal.Readback.Permit.IssuedAt)
	withdraw := NewPFScopeRetirementPeerPermit(workID, p, PFScopeRetirementWithdraw, digest, hex.EncodeToString(protection[:]), s.Peer.WithdrawalDigest, withdrawAt)
	if withdrawAt.Before(routeStageTime(s.Protection.Readback.ObservedAt)) || s.Withdrawal.Verify(withdraw, signer) != nil {
		return ErrRouteStageReceipt
	}
	return nil
}

// NewPFScopeRetirementPeerPermit binds a short authorization to the unchanged
// OpenWrt activation and, for withdrawal, to an exact signed protection.
func NewPFScopeRetirementPeerPermit(workID string, p RouteStagePermit, phase PFScopeRetirementPeerPhase,
	activation, protection, program string, now time.Time,
) PFScopeRetirementPeerPermit {
	return PFScopeRetirementPeerPermit{Version: pfScopeRetirementPermitVersion, WorkID: workID, Peer: p.Target.Scope,
		AuthorityID: p.Assignment.AuthorityID, Epoch: p.Assignment.Epoch, Generation: p.Assignment.AuthorityGeneration,
		PeerFence: p.Assignment.Fence, Phase: phase, ActivationDigest: activation, ProtectionDigest: protection,
		ProgramDigest: program, IssuedAt: now.UTC().Format(time.RFC3339Nano), ExpiresAt: now.Add(PFScopeRetirementPeerPermitLifetime).UTC().Format(time.RFC3339Nano)}
}

func (p PFScopeRetirementPeerPermit) ValidAt(now time.Time) bool {
	issued, expires := routeStageTime(p.IssuedAt), routeStageTime(p.ExpiresAt)
	return p.Version == pfScopeRetirementPermitVersion && inventoryID(p.WorkID) && ValidNodeRetirementScope(p.Peer) &&
		validRouteStageText(p.AuthorityID) && validRouteStageText(p.Epoch) && p.Generation > 0 && p.PeerFence > 0 &&
		proofDigest(p.ActivationDigest) && proofDigest(p.ProgramDigest) &&
		(p.Phase == PFScopeRetirementProtect && p.ProtectionDigest == "" || p.Phase == PFScopeRetirementWithdraw && proofDigest(p.ProtectionDigest)) &&
		!issued.IsZero() && expires.After(issued) && expires.Sub(issued) <= PFScopeRetirementPeerPermitLifetime &&
		!now.Before(issued) && now.Before(expires)
}

type PFScopeRetirementPeerReadback struct {
	Permit               PFScopeRetirementPeerPermit `json:"permit"`
	ObservedAt           string                      `json:"observedAt"`
	DefinitionsDigest    string                      `json:"definitionsSha256"`
	ForwardDigest        string                      `json:"forwardSha256"`
	ClassifierDigest     string                      `json:"classifierSha256"`
	ForwardJumpDigest    string                      `json:"forwardJumpSha256"`
	ClassifierJumpDigest string                      `json:"classifierJumpSha256"`
}

type SignedPFScopeRetirementPeerReadback struct {
	Readback  PFScopeRetirementPeerReadback `json:"readback"`
	Signature string                        `json:"signature"`
}

func (r PFScopeRetirementPeerReadback) Valid() bool {
	observed := routeStageTime(r.ObservedAt)
	return !observed.IsZero() && r.Permit.ValidAt(observed) && r.DefinitionsDigest == r.Permit.ProgramDigest &&
		proofDigest(r.ForwardDigest) && proofDigest(r.ClassifierDigest) && proofDigest(r.ForwardJumpDigest) && proofDigest(r.ClassifierJumpDigest)
}

func SignPFScopeRetirementPeerReadback(r PFScopeRetirementPeerReadback, key ed25519.PrivateKey) (SignedPFScopeRetirementPeerReadback, error) {
	if len(key) != ed25519.PrivateKeySize || !r.Valid() {
		return SignedPFScopeRetirementPeerReadback{}, ErrRouteStageReceipt
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return SignedPFScopeRetirementPeerReadback{}, err
	}
	return SignedPFScopeRetirementPeerReadback{Readback: r, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, raw))}, nil
}

func (r SignedPFScopeRetirementPeerReadback) Verify(expected PFScopeRetirementPeerPermit, signer NodeRecoverySigner) error {
	if expected != r.Readback.Permit || signer.Scope != expected.Peer || !r.Readback.Valid() {
		return ErrRouteStageReceipt
	}
	public, keyErr := base64.RawURLEncoding.Strict().DecodeString(signer.PublicKey)
	signature, sigErr := base64.RawURLEncoding.Strict().DecodeString(r.Signature)
	raw, encodeErr := json.Marshal(r.Readback)
	if keyErr != nil || sigErr != nil || encodeErr != nil || len(public) != ed25519.PublicKeySize ||
		!ed25519.Verify(ed25519.PublicKey(public), raw, signature) {
		return ErrRouteStageReceipt
	}
	return nil
}
