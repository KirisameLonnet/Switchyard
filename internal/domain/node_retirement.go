package domain

import (
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var (
	ErrPFContinuationScopeRetired = PFContinuationReason("pf-continuation-scope-retired")
	ErrNodeRetirementNotFound     = errors.New("node is not registered in this scope")
	ErrNodeRetirementChanged      = errors.New("node retirement plan or operation changed")
	ErrNodeRetirementBlocked      = errors.New("node retirement prerequisites are incomplete")
)

type NodeRetirementBlocker struct {
	Reason string
	Count  uint32
	IDs    []string
}

type NodeRetirementPreview struct {
	Scope      NodeRecoveryScope
	Blockers   []NodeRetirementBlocker
	PlanDigest string
}

type NodeRetirementRequest struct {
	Scope       NodeRecoveryScope
	PlanDigest  string
	OperationID string
}

func ValidNodeRetirementScope(scope NodeRecoveryScope) bool {
	return (InventoryObservationScope{NodeRecoveryScope: scope, IngressPointID: "retirement"}).Valid()
}

func (r NodeRetirementRequest) Valid() bool {
	return ValidNodeRetirementScope(r.Scope) && proofDigest(r.PlanDigest) && inventoryID(r.OperationID)
}

type PFIsolationDeclaration struct {
	Method     string    `json:"method"`
	Location   string    `json:"location"`
	IsolatedAt time.Time `json:"isolatedAt"`
}

func (d PFIsolationDeclaration) ValidAt(now time.Time) bool {
	switch d.Method {
	case "disconnected", "powered-off", "virtual-nic-removed", "other":
	default:
		return false
	}
	return len(d.Location) > 0 && len(d.Location) <= 512 && utf8.ValidString(d.Location) &&
		strings.TrimSpace(d.Location) == d.Location && strings.IndexFunc(d.Location, unicode.IsControl) == -1 &&
		!d.IsolatedAt.IsZero() && !d.IsolatedAt.After(now)
}

type PFScopeRetirementRequest struct {
	NodeRetirementRequest
	ConfirmationName string
	Isolation        PFIsolationDeclaration
}

func PFScopeRetirementName(scope NodeRecoveryScope) string {
	return scope.NodeID + "/" + scope.NamespaceID
}

func (r PFScopeRetirementRequest) ValidAt(now time.Time) bool {
	return r.Valid() && r.ConfirmationName == PFScopeRetirementName(r.Scope) && r.Isolation.ValidAt(now)
}

type PFScopeRetirementWork struct {
	ID          string                  `json:"id"`
	Scope       NodeRecoveryScope       `json:"scope"`
	ActorID     string                  `json:"actorId"`
	OperationID string                  `json:"operationId"`
	PlanDigest  string                  `json:"planDigest"`
	Isolation   PFIsolationDeclaration  `json:"isolation"`
	Release     RouteStageRelease       `json:"release"`
	RetiredAt   time.Time               `json:"retiredAt"`
	PeerCleanup string                  `json:"peerCleanupState"`
	Peers       []PFScopeRetirementPeer `json:"peers"`
}

type PFScopeRetirementPeer struct {
	Scope            NodeRecoveryScope        `json:"scope"`
	Sources          []LinuxForwardBlock      `json:"sources"`
	ProtectionDigest string                   `json:"protectionSha256"`
	WithdrawalDigest string                   `json:"withdrawalSha256"`
	Activation       *SignedRouteStageReceipt `json:"activation,omitempty"`
}
