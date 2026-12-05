package domain

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	RouteStagePermitVersion        = "switchyard.route-stage-permit.v2"
	RouteStageReceiptVersion       = "switchyard.route-stage-receipt.v2"
	RouteStagePermitLifetime       = 3 * time.Minute
	RouteStageReadinessLifetime    = 30 * time.Second
	EnrolledRouteStagePollInterval = 5 * time.Second
	maxRouteStagePrerequisites     = 128
)

var ErrRouteStagePermit = errors.New("native route stage permit is invalid or stale")
var ErrRouteStageReceipt = errors.New("native route stage receipt is invalid")
var ErrPFActivationFailureSuperseded = errors.New("PF activation failure assignment or attempt was superseded")

const PFActivationFailureSupersededReason = "PF_ACTIVATION_FAILURE_SUPERSEDED"

type RouteStageRelease struct {
	ResourceID      string `json:"resourceId"`
	WorkID          string `json:"workId"`
	Revision        uint64 `json:"revision"`
	InputGeneration uint64 `json:"inputGeneration"`
	PlanHash        string `json:"planHash"`
	ArtifactDigest  string `json:"artifactSha256"`
}

func (r RouteStageRelease) Valid() bool {
	work, hasPrefix := strings.CutPrefix(r.WorkID, "work-")
	return validRouteStageText(r.ResourceID) && hasPrefix && proofDigest(work) && r.Revision > 0 &&
		r.InputGeneration > 0 && proofDigest(r.PlanHash) && proofDigest(r.ArtifactDigest)
}

// RouteStageAssignment is shared by all stages of a particular native
// namespace. Renewing an individual stage does not advance this fence.
type RouteStageAssignment struct {
	Scope                   NodeRecoveryScope   `json:"scope"`
	Platform                string              `json:"platform"`
	AuthorityID             string              `json:"authorityId"`
	Epoch                   string              `json:"epoch"`
	AuthorityGeneration     uint64              `json:"authorityGeneration"`
	Fence                   uint64              `json:"assignmentFence"`
	Release                 RouteStageRelease   `json:"release"`
	ProjectedArtifactDigest string              `json:"projectedArtifactSha256"`
	ExpectedRevision        uint64              `json:"expectedRevision"`
	PredecessorDigest       string              `json:"predecessorReceiptSha256,omitempty"`
	TakeoverDigest          string              `json:"takeoverReceiptSha256,omitempty"`
	PFContinuation          PFRouteContinuation `json:"pfContinuation,omitzero"`
}

type RouteStageIdentity struct {
	Scope         NodeRecoveryScope `json:"scope"`
	Platform      string            `json:"platform"`
	StepID        string            `json:"stepId"`
	Stage         NativeStage       `json:"stage"`
	ProgramDigest string            `json:"programSha256"`
}

// RouteStagePin names one direct dependency as observed by the issuer. The
// issuer and node also have to verify its dependencies against current ready
// records, since an old receipt never proves continued availability.
type RouteStagePin struct {
	Identity        RouteStageIdentity `json:"identity"`
	AssignmentFence uint64             `json:"assignmentFence"`
	AttemptFence    uint64             `json:"attemptFence"`
	ReceiptDigest   string             `json:"receiptSha256"`
	ReadyRevision   int64              `json:"readyRevision"`
}

type RouteStagePermit struct {
	SchemaVersion string               `json:"schemaVersion"`
	Assignment    RouteStageAssignment `json:"assignment"`
	Target        RouteStageIdentity   `json:"target"`
	AttemptFence  uint64               `json:"attemptFence"`
	OperationID   string               `json:"operationId"`
	RecoveryFrom  string               `json:"recoveryReceiptSha256,omitempty"`
	Prerequisites []RouteStagePin      `json:"prerequisites,omitempty"`
	IssuedAt      string               `json:"issuedAt"`
	ExpiresAt     string               `json:"expiresAt"`
}

func (p RouteStagePermit) Valid() bool {
	issued, expiry := routeStageTime(p.IssuedAt), routeStageTime(p.ExpiresAt)
	if p.SchemaVersion != RouteStagePermitVersion || !p.Assignment.Valid() || !p.Target.Valid() ||
		p.Assignment.Scope != p.Target.Scope || p.Assignment.Platform != p.Target.Platform ||
		p.AttemptFence == 0 || !validRouteStageText(p.OperationID) || issued.IsZero() || expiry.IsZero() ||
		!expiry.After(issued) || expiry.Sub(issued) > RouteStagePermitLifetime || len(p.Prerequisites) > maxRouteStagePrerequisites {
		return false
	}
	if p.RecoveryFrom != "" && (!proofDigest(p.RecoveryFrom) || p.Target.Platform != "opnsense" || p.Target.Stage != ActivateIngress) {
		return false
	}
	for i, dependency := range p.Prerequisites {
		id := dependency.Identity
		if !id.Valid() || id.Scope.TenantID != p.Target.Scope.TenantID || id.StepID == p.Target.StepID ||
			dependency.AssignmentFence == 0 || dependency.AttemptFence == 0 || dependency.ReadyRevision <= 0 ||
			!proofDigest(dependency.ReceiptDigest) || i > 0 && p.Prerequisites[i-1].Identity.StepID >= id.StepID {
			return false
		}
		if p.Assignment.PFContinuation != (PFRouteContinuation{}) && id.Scope != p.Target.Scope {
			return false
		}
		if id.Scope == p.Target.Scope &&
			(id.Platform != p.Target.Platform || dependency.AssignmentFence != p.Assignment.Fence) {
			return false
		}
	}
	return true
}

func (p RouteStagePermit) ValidAt(now time.Time) bool {
	return p.Valid() && !now.Before(routeStageTime(p.IssuedAt)) && now.Before(routeStageTime(p.ExpiresAt))
}

func (p RouteStagePermit) Equal(other RouteStagePermit) bool {
	return p.SchemaVersion == other.SchemaVersion && p.Assignment == other.Assignment && p.Target == other.Target &&
		p.AttemptFence == other.AttemptFence && p.OperationID == other.OperationID && p.RecoveryFrom == other.RecoveryFrom &&
		p.IssuedAt == other.IssuedAt && p.ExpiresAt == other.ExpiresAt && slices.Equal(p.Prerequisites, other.Prerequisites)
}

func (a RouteStageAssignment) Valid() bool {
	r := a.Release
	if a.TakeoverDigest != "" && (!proofDigest(a.TakeoverDigest) || a.PredecessorDigest == "") {
		return false
	}
	if a.PFContinuation != (PFRouteContinuation{}) {
		if !a.validPFContinuation() {
			return false
		}
	} else if a.PredecessorDigest != "" && (!proofDigest(a.PredecessorDigest) || a.Fence <= 1 ||
		a.ExpectedRevision == 0 || a.ExpectedRevision >= r.Revision) {
		return false
	}
	return validRouteStageScope(a.Scope, a.Platform) && validRouteStageText(a.AuthorityID) && validRouteStageText(a.Epoch) &&
		a.AuthorityGeneration > 0 && a.Fence > 0 && r.Valid() && a.ExpectedRevision <= r.Revision && proofDigest(a.ProjectedArtifactDigest)
}

func (s RouteStageIdentity) Valid() bool {
	return validRouteStageScope(s.Scope, s.Platform) && proofDigest(s.StepID) && proofDigest(s.ProgramDigest) && s.Stage.IsRouteStage()
}

func validRouteStageScope(scope NodeRecoveryScope, platform string) bool {
	return (platform == "linux" || platform == "opnsense" || platform == "openwrt") && validRouteStageText(scope.TenantID) &&
		validRouteStageText(scope.NodeID) && validRouteStageText(scope.NamespaceID)
}

func validRouteStageText(value string) bool {
	return len(value) != 0 && len(value) <= 256 && utf8.ValidString(value) &&
		strings.TrimSpace(value) == value && !strings.ContainsFunc(value, unicode.IsControl)
}

func routeStageTime(value string) time.Time {
	stamp, err := time.Parse(time.RFC3339Nano, value)
	if err != nil || stamp.UTC().Format(time.RFC3339Nano) != value {
		return time.Time{}
	}
	return stamp
}

// RouteStageReceipt records a single durable stage result. Even a valid
// immutable receipt must not recreate readiness after that stage is revoked.
type RouteStageReceipt struct {
	SchemaVersion     string           `json:"schemaVersion"`
	Permit            RouteStagePermit `json:"permit"`
	ObservedAt        string           `json:"observedAt"`
	ObservationDigest string           `json:"observationSha256,omitempty"`
	JournalDigest     string           `json:"journalSha256,omitempty"`
	FailureCode       string           `json:"failureCode,omitempty"`
	FailureSummary    string           `json:"failureSummary,omitempty"`
}

type SignedRouteStageReceipt struct {
	Receipt   RouteStageReceipt `json:"receipt"`
	Signature string            `json:"signature"`
}

func (r RouteStageReceipt) signable() ([]byte, error) {
	at := routeStageTime(r.ObservedAt)
	if r.SchemaVersion != RouteStageReceiptVersion || !r.Permit.Valid() {
		return nil, ErrRouteStageReceipt
	}
	if r.FailureCode != "" || r.FailureSummary != "" {
		if r.Permit.Target.Stage != ActivateIngress ||
			!ValidActivationFailureSummary(r.Permit.Target.Platform, r.FailureCode, r.FailureSummary) ||
			r.ObservationDigest != "" || r.JournalDigest != "" ||
			at.Before(routeStageTime(r.Permit.IssuedAt)) {
			return nil, ErrRouteStageReceipt
		}
		expiry := routeStageTime(r.Permit.ExpiresAt)
		if r.FailureCode == OPNsenseActivationInterrupted {
			// ObservedAt is the restored checkpoint readback, which can be
			// after a long outage. Only this failure-only proof has that meaning.
			if r.Permit.Assignment.PFContinuation == (PFRouteContinuation{}) || r.Permit.RecoveryFrom != "" || at.Before(expiry) {
				return nil, ErrRouteStageReceipt
			}
		} else if at.After(expiry.Add(RouteStagePermitLifetime)) {
			return nil, ErrRouteStageReceipt
		}
	} else if !r.Permit.ValidAt(at) || !proofDigest(r.ObservationDigest) || !proofDigest(r.JournalDigest) {
		return nil, ErrRouteStageReceipt
	}
	return json.Marshal(r)
}

func SignRouteStageReceipt(receipt RouteStageReceipt, key ed25519.PrivateKey) (SignedRouteStageReceipt, error) {
	if len(key) != ed25519.PrivateKeySize {
		return SignedRouteStageReceipt{}, ErrRouteStageReceipt
	}
	raw, err := receipt.signable()
	if err != nil {
		return SignedRouteStageReceipt{}, err
	}
	return SignedRouteStageReceipt{Receipt: receipt, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, raw))}, nil
}

func (s SignedRouteStageReceipt) Verify(issued RouteStagePermit, signer NodeRecoverySigner) error {
	if s.Receipt.FailureCode != "" || s.Receipt.FailureSummary != "" {
		return ErrRouteStageReceipt
	}
	return s.verify(issued, signer)
}

func (s SignedRouteStageReceipt) VerifyFailure(issued RouteStagePermit, signer NodeRecoverySigner) error {
	if s.Receipt.FailureCode == "" {
		return ErrRouteStageReceipt
	}
	return s.verify(issued, signer)
}

func (s SignedRouteStageReceipt) verify(issued RouteStagePermit, signer NodeRecoverySigner) error {
	if signer.Scope != issued.Target.Scope || !s.Receipt.Permit.Equal(issued) {
		return ErrRouteStageReceipt
	}
	raw, err := s.Receipt.signable()
	if err != nil || !verifyRoutedObservationSignature(raw, s.Signature, signer.PublicKey) {
		return ErrRouteStageReceipt
	}
	return nil
}
