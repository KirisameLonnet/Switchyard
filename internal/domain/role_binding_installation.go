package domain

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"
)

const RoleBindingPermitVersion = "switchyard.role-binding-permit.v1"
const RoleBindingInstallationVersion = "switchyard.role-binding-installation.v1"

var ErrRoleBindingInstallation = errors.New("role binding installation is invalid or not authorized")
var ErrRoleBindingNotIssued = errors.New("no role binding assignment has been issued")

type RoleBindingCurrent struct {
	Permit   RoleBindingPlanPermit
	Recorded bool
}

// RoleBindingPlanPermit is a separate execution protocol. Neither an initial
// block permit nor a routed permit authorizes binding installation or removal.
// ExpectedCurrentRevision refers to the confirmed native predecessor, which
// can differ from the preceding intent revision when candidates were skipped.
type RoleBindingPlanPermit struct {
	SchemaVersion           string `json:"schemaVersion"`
	TenantID                string `json:"tenantId"`
	NodeID                  string `json:"nodeId"`
	NamespaceID             string `json:"namespaceId"`
	ResourceID              string `json:"resourceId"`
	WorkID                  string `json:"workId"`
	TargetRevision          uint64 `json:"targetRevision"`
	ExpectedCurrentRevision uint64 `json:"expectedCurrentRevision"`
	PreviousReceiptSHA256   string `json:"previousReceiptSha256"`
	InputGeneration         uint64 `json:"inputGeneration"`
	PlanHash                string `json:"planHash"`
	ArtifactDigest          string `json:"artifactDigest"`
	AuthorityEpoch          string `json:"authorityEpoch"`
	AuthorityGeneration     uint64 `json:"authorityGeneration"`
	NodeFence               uint64 `json:"nodeFence"`
	OperationID             string `json:"operationId"`
	ExpiresAt               string `json:"expiresAt"`
}

func (p RoleBindingPlanPermit) RecoveryScope() NodeRecoveryScope {
	return NodeRecoveryScope{TenantID: p.TenantID, NodeID: p.NodeID, NamespaceID: p.NamespaceID}
}

// MatchesTarget compares the immutable execution target and its confirmed
// native predecessor. Renewal changes only the attempt, fence and deadline.
func (p RoleBindingPlanPermit) MatchesTarget(other RoleBindingPlanPermit) bool {
	if !p.Valid() || !other.Valid() {
		return false
	}
	p.OperationID, other.OperationID = "", ""
	p.NodeFence, other.NodeFence = 0, 0
	p.ExpiresAt, other.ExpiresAt = "", ""
	return p == other
}

func (p RoleBindingPlanPermit) Valid() bool {
	expiry, err := time.Parse(time.RFC3339, p.ExpiresAt)
	if p.SchemaVersion != RoleBindingPermitVersion || !inventoryID(p.TenantID) || !inventoryID(p.NodeID) || !inventoryID(p.NamespaceID) ||
		!IsRoleBindingResourceID(p.ResourceID) || !inventoryID(p.WorkID) || !inventoryID(p.OperationID) ||
		!inventoryID(p.AuthorityEpoch) || p.AuthorityGeneration == 0 || p.NodeFence == 0 ||
		p.TargetRevision == 0 || p.TargetRevision <= p.ExpectedCurrentRevision || p.InputGeneration == 0 ||
		!proofDigest(p.PlanHash) || !proofDigest(p.ArtifactDigest) || err != nil || expiry.UTC().Format(time.RFC3339) != p.ExpiresAt {
		return false
	}
	return p.ExpectedCurrentRevision == 0 && p.PreviousReceiptSHA256 == "" ||
		p.ExpectedCurrentRevision != 0 && proofDigest(p.PreviousReceiptSHA256)
}

type RoleBindingInstallation struct {
	SchemaVersion  string                `json:"schemaVersion"`
	AuthorityID    string                `json:"authorityId"`
	Permit         RoleBindingPlanPermit `json:"permit"`
	ObservedDigest string                `json:"observedDigest"`
}

type SignedRoleBindingInstallation struct {
	Installation RoleBindingInstallation `json:"installation"`
	Signature    string                  `json:"signature"`
}

type RoleBindingAssignment struct {
	Permit      RoleBindingPlanPermit          `json:"permit"`
	Artifact    []byte                         `json:"artifact"`
	Predecessor *SignedRoleBindingInstallation `json:"predecessor,omitempty"`
}

func (i RoleBindingInstallation) signable() ([]byte, error) {
	if i.SchemaVersion != RoleBindingInstallationVersion || !inventoryID(i.AuthorityID) || !i.Permit.Valid() || !proofDigest(i.ObservedDigest) {
		return nil, ErrRoleBindingInstallation
	}
	return json.Marshal(i)
}

func SignRoleBindingInstallation(i RoleBindingInstallation, key ed25519.PrivateKey) (SignedRoleBindingInstallation, error) {
	raw, err := i.signable()
	if err != nil || len(key) != ed25519.PrivateKeySize {
		return SignedRoleBindingInstallation{}, ErrRoleBindingInstallation
	}
	return SignedRoleBindingInstallation{Installation: i, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, raw))}, nil
}

func (s SignedRoleBindingInstallation) Verify(authority string, signer NodeRecoverySigner) error {
	raw, err := s.Installation.signable()
	if err != nil || s.Installation.AuthorityID != authority || s.Installation.Permit.RecoveryScope() != signer.Scope ||
		!verifyRoutedObservationSignature(raw, s.Signature, signer.PublicKey) {
		return ErrRoleBindingInstallation
	}
	return nil
}
