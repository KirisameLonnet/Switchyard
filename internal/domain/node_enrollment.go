package domain

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	NodeEnrollmentVersion         = "switchyard.node-enrollment.v1"
	NodeEnrollmentLifetime        = 15 * time.Minute
	NodeCertificateLifetime       = 7 * 24 * time.Hour
	NodeEnrollmentCredentialLen   = 32
	NodeEnrollmentCSRLimit        = 4096
	NodeEnrollmentCertLimit       = 4096
	EnrolledPolicyAssignmentLimit = 1 << 20
)

var (
	ErrNodeEnrollmentInvalid  = errors.New("node enrollment request is invalid")
	ErrNodeEnrollmentDenied   = errors.New("node enrollment credential is unavailable or denied")
	ErrNodeEnrollmentConflict = errors.New("node enrollment changed")
)

type NodeEnrollmentPlatform string

const (
	NodeEnrollmentLinux    NodeEnrollmentPlatform = "linux"
	NodeEnrollmentOpenWrt  NodeEnrollmentPlatform = "openwrt"
	NodeEnrollmentOPNsense NodeEnrollmentPlatform = "opnsense"
)

func (p NodeEnrollmentPlatform) AcceptsSource(kind InventorySourceKind) bool {
	switch p {
	case NodeEnrollmentLinux:
		return kind == InventoryLinuxNetlink
	case NodeEnrollmentOpenWrt:
		return kind == InventoryOpenWrtNetifd
	case NodeEnrollmentOPNsense:
		return kind == InventoryOPNsenseConfigd
	default:
		return false
	}
}

type NodeEnrollmentSpec struct {
	TenantID    string                 `json:"tenantId"`
	Alias       string                 `json:"alias"`
	Platform    NodeEnrollmentPlatform `json:"platform"`
	NamespaceID string                 `json:"namespaceId"`
	OperationID string                 `json:"operationId"`
}

func (s NodeEnrollmentSpec) Valid() bool {
	if !inventoryID(s.TenantID) || !inventoryID(s.OperationID) || len(s.OperationID) > 128 ||
		!inventoryID(s.NamespaceID) || len(s.NamespaceID) > 128 || !utf8.ValidString(s.Alias) ||
		len(s.Alias) > 192 || strings.TrimSpace(s.Alias) != s.Alias || s.Alias == "" ||
		strings.IndexFunc(s.Alias, unicode.IsControl) != -1 {
		return false
	}
	switch s.Platform {
	case NodeEnrollmentLinux:
		return true
	case NodeEnrollmentOpenWrt, NodeEnrollmentOPNsense:
		return s.NamespaceID == "root"
	default:
		return false
	}
}

type EnrolledNodeCertificate struct {
	DER       []byte    `json:"der"`
	CSRSHA256 string    `json:"csrSha256"`
	ExpiresAt time.Time `json:"expiresAt"`
}

func (c EnrolledNodeCertificate) SHA256() string {
	sum := sha256.Sum256(c.DER)
	return hex.EncodeToString(sum[:])
}

func (c EnrolledNodeCertificate) Valid() bool {
	return len(c.DER) > 0 && len(c.DER) <= NodeEnrollmentCertLimit &&
		proofDigest(c.CSRSHA256) && !c.ExpiresAt.IsZero()
}

type NodeEnrollment struct {
	Version             string                   `json:"version"`
	ID                  string                   `json:"id"`
	Scope               NodeRecoveryScope        `json:"scope"`
	Spec                NodeEnrollmentSpec       `json:"spec"`
	Authority           IdentityAuthority        `json:"authority"`
	ActorID             string                   `json:"actorId"`
	GrantFenceRevision  uint64                   `json:"grantFenceRevision"`
	GrantEpochRevision  uint64                   `json:"grantEpochRevision"`
	CredentialSHA256    string                   `json:"credentialSha256"`
	ExpiresAt           time.Time                `json:"expiresAt"`
	ReceiptPublicKey    string                   `json:"receiptPublicKey,omitempty"`
	InitialCertificate  *EnrolledNodeCertificate `json:"initialCertificate,omitempty"`
	CurrentCertificate  *EnrolledNodeCertificate `json:"currentCertificate,omitempty"`
	PreviousCertificate string                   `json:"previousCertificateSha256,omitempty"`
	Cancelled           bool                     `json:"cancelled,omitempty"`
	Disabled            bool                     `json:"disabled,omitempty"`
}

func (n NodeEnrollment) Valid() bool {
	if n.Version != NodeEnrollmentVersion || !proofDigest(n.ID) || n.Scope.NodeID != "node-"+n.ID ||
		!n.Spec.Valid() || n.Scope.TenantID != n.Spec.TenantID || n.Scope.NamespaceID != n.Spec.NamespaceID ||
		!inventoryID(n.ActorID) || !inventoryID(n.Authority.ID) || !inventoryID(n.Authority.Epoch) ||
		n.Authority.Generation == 0 || n.GrantFenceRevision == 0 || n.GrantEpochRevision == 0 ||
		!proofDigest(n.CredentialSHA256) || n.ExpiresAt.IsZero() {
		return false
	}
	if n.InitialCertificate == nil {
		return n.ReceiptPublicKey == "" && n.CurrentCertificate == nil && n.PreviousCertificate == "" && !n.Disabled
	}
	if n.Cancelled || !n.InitialCertificate.Valid() || n.CurrentCertificate == nil || !n.CurrentCertificate.Valid() ||
		n.PreviousCertificate != "" && !proofDigest(n.PreviousCertificate) {
		return false
	}
	_, _, err := NodeRecoveryPublicKey(n.ReceiptPublicKey)
	return err == nil
}

func (n NodeEnrollment) State(now time.Time) string {
	switch {
	case n.Disabled:
		return "disabled"
	case n.Cancelled:
		return "cancelled"
	case n.CurrentCertificate != nil:
		if !now.Before(n.CurrentCertificate.ExpiresAt) {
			return "credential-expired"
		}
		return "connected"
	case !now.Before(n.ExpiresAt):
		return "expired"
	default:
		return "waiting"
	}
}

func (n NodeEnrollment) ReceiptSigner() NodeRecoverySigner {
	return NodeRecoverySigner{Scope: n.Scope, PublicKey: n.ReceiptPublicKey}
}

func NodeEnrollmentID(tenantID, actorID, operationID string) string {
	return enrollmentDigest([]string{NodeEnrollmentVersion, tenantID, actorID, operationID})
}

// EnrolledPolicyTargetResourceID gives each enrolled namespace one private
// deployment resource, independent of the editable policy packages it uses.
func EnrolledPolicyTargetResourceID(scope NodeRecoveryScope) string {
	enrollment, known := strings.CutPrefix(scope.NodeID, "node-")
	if !known || !ValidNodeEnrollmentID(enrollment) ||
		!inventoryID(scope.TenantID) || !inventoryID(scope.NamespaceID) {
		return ""
	}
	return "device-deployment-" + enrollmentDigest([]string{NodeEnrollmentVersion, scope.TenantID, scope.NodeID, scope.NamespaceID})
}

func IsEnrolledPolicyTargetResourceID(resource string) bool {
	value, known := strings.CutPrefix(resource, "device-deployment-")
	return known && inventoryDigest(value)
}

func ValidNodeEnrollmentID(id string) bool { return proofDigest(id) }

func NodeEnrollmentClaimMessage(tenantID, id string, platform NodeEnrollmentPlatform, csrDER []byte) []byte {
	hash := sha256.Sum256(csrDER)
	raw, _ := json.Marshal([]string{NodeEnrollmentVersion, "redeem", tenantID, id, string(platform), hex.EncodeToString(hash[:])})
	return raw
}

func ValidNodeEnrollmentClaim(tenantID, id string, platform NodeEnrollmentPlatform, csr, key, proof []byte) bool {
	return inventoryID(tenantID) && proofDigest(id) && len(csr) > 0 && len(csr) <= NodeEnrollmentCSRLimit &&
		len(key) == ed25519.PublicKeySize && len(proof) == ed25519.SignatureSize &&
		ed25519.Verify(ed25519.PublicKey(key), NodeEnrollmentClaimMessage(tenantID, id, platform, csr), proof)
}

func NodeEnrollmentCredentialHash(value string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(raw) != NodeEnrollmentCredentialLen || base64.RawURLEncoding.EncodeToString(raw) != value {
		return "", ErrNodeEnrollmentDenied
	}
	digest := sha256.Sum256(raw)
	clear(raw)
	return hex.EncodeToString(digest[:]), nil
}

func enrollmentDigest(values []string) string {
	raw, _ := json.Marshal(values)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
