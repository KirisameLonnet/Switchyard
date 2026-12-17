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
)

// Egress switching is node-local: the control plane publishes an approved
// candidate order, and the node may only move the selector within it. This
// file defines the directives the control plane sends, the durable local
// state, and the signed observations the node reports back. None of it is
// intent authority; the node never writes intent.

const (
	EgressSwitchObservationVersion = "switchyard.egress-switch-observation.v1"
	EgressSwitchAlertVersion       = "switchyard.egress-switch-alert.v1"
)

var ErrEgressSwitch = errors.New("invalid egress switch directive or observation")

// EgressSwitchMode is one policy group's switching mode.
type EgressSwitchMode string

const (
	// EgressSwitchAuto moves to the next healthy candidate on a declared
	// fault, and back to a higher-priority candidate after the hysteresis
	// cooldown.
	EgressSwitchAuto EgressSwitchMode = "auto"
	// EgressSwitchFixed never switches automatically; a fault only alerts.
	EgressSwitchFixed EgressSwitchMode = "fixed"
)

func (m EgressSwitchMode) Valid() bool { return m == EgressSwitchAuto || m == EgressSwitchFixed }

const (
	DefaultEgressSwitchCooldown     = 120 * time.Second
	DefaultEgressSwitchWindow       = 10 * time.Minute
	DefaultEgressSwitchMaxPerWindow = uint32(4)
	EgressSwitchMaxWindow           = 24 * time.Hour
	EgressSwitchMaxCooldown         = 24 * time.Hour
	EgressSwitchMaxPerLimit         = uint32(1000)
)

// EgressSwitchDirective is the control plane's per-group switching policy.
// MaxSwitches per SwitchWindow caps how often the node may move the selector;
// exceeding it keeps the current candidate and raises an alert. Cooldown is the
// minimum time before returning to a higher-priority candidate.
type EgressSwitchDirective struct {
	Mode         EgressSwitchMode `json:"mode"`
	MaxSwitches  uint32           `json:"maxSwitches"`
	SwitchWindow time.Duration    `json:"switchWindow"`
	Cooldown     time.Duration    `json:"cooldown"`
	// Ceiling is the highest-priority candidate automatic switching may use:
	// the node only serves and moves among candidates at this position and
	// after it. Nil means no ceiling. A manual pin still wins over it.
	Ceiling *SelectorPosition `json:"ceiling,omitempty"`
}

func DefaultEgressSwitchDirective() EgressSwitchDirective {
	return EgressSwitchDirective{Mode: EgressSwitchAuto, MaxSwitches: DefaultEgressSwitchMaxPerWindow,
		SwitchWindow: DefaultEgressSwitchWindow, Cooldown: DefaultEgressSwitchCooldown}
}

func (d EgressSwitchDirective) Valid() bool {
	return d.Mode.Valid() && d.MaxSwitches > 0 && d.MaxSwitches <= EgressSwitchMaxPerLimit &&
		d.SwitchWindow > 0 && d.SwitchWindow <= EgressSwitchMaxWindow && d.Cooldown >= 0 && d.Cooldown <= EgressSwitchMaxCooldown &&
		(d.Ceiling == nil || d.Ceiling.ValidFor(maxEgressSwitchCandidates))
}

// EgressSwitchPin is a temporary manual choice. It names a position in one
// published plan and expires with that plan, so a new release never inherits a
// stale operator choice.
type EgressSwitchPin struct {
	GroupID  string           `json:"groupId"`
	Position SelectorPosition `json:"position"`
	PlanHash string           `json:"planHash"`
	IssuedAt time.Time        `json:"issuedAt"`
}

func (p EgressSwitchPin) ValidFor(groupID, planHash string, candidates int) bool {
	return p.GroupID == groupID && isEgressGroupID(groupID) && proofDigest(p.PlanHash) && p.PlanHash == planHash &&
		p.Position.ValidFor(candidates) && !p.IssuedAt.IsZero()
}

// EgressSwitchAlertKind names why the node did not protect the group the way
// the directive asked. It never replaces a switch record.
type EgressSwitchAlertKind string

const (
	// EgressSwitchSuspectStalled reports a group whose current candidate has
	// stayed suspect past the stall threshold without a declared fault.
	EgressSwitchSuspectStalled EgressSwitchAlertKind = "suspect-stalled"
	// EgressSwitchFixedFault reports a fixed group whose current candidate
	// failed; the node alerts and does not switch.
	EgressSwitchFixedFault EgressSwitchAlertKind = "fixed-fault"
	// EgressSwitchPinnedFault reports a manually pinned candidate that failed.
	EgressSwitchPinnedFault EgressSwitchAlertKind = "pinned-fault"
	// EgressSwitchRateLimited reports a switch the cap refused.
	EgressSwitchRateLimited EgressSwitchAlertKind = "switch-rate-limited"
	// EgressSwitchAllFaulted reports a group with no healthy candidate, which
	// the dataplane blocks.
	EgressSwitchAllFaulted EgressSwitchAlertKind = "all-candidates-faulted"
	// EgressSwitchPinRejected reports a manual choice this version cannot
	// honour: another plan, another group, or a position outside the approved
	// candidates. It is refused, never clamped, and the group keeps running.
	EgressSwitchPinRejected EgressSwitchAlertKind = "pin-rejected"
	// EgressSwitchStateReset reports recovery of a damaged group snapshot.
	EgressSwitchStateReset EgressSwitchAlertKind = "state-reset"
	// EgressSwitchCeilingRejected reports a ceiling that names no candidate of
	// the published version. It is reported, never clamped, and the group keeps
	// switching without a ceiling.
	EgressSwitchCeilingRejected EgressSwitchAlertKind = "ceiling-rejected"
)

func (k EgressSwitchAlertKind) Valid() bool {
	switch k {
	case EgressSwitchSuspectStalled, EgressSwitchFixedFault, EgressSwitchPinnedFault, EgressSwitchRateLimited,
		EgressSwitchAllFaulted, EgressSwitchPinRejected, EgressSwitchStateReset, EgressSwitchCeilingRejected:
		return true
	}
	return false
}

// EgressSwitchEvidence pins the probe evidence behind one decision: the phase
// and observation time of both candidates plus their failure classification.
// It is evidence, not proof of path reachability.
type EgressSwitchEvidence struct {
	FromPhase      EgressHealthPhase  `json:"fromPhase"`
	FromObservedAt time.Time          `json:"fromObservedAt"`
	ToPhase        EgressHealthPhase  `json:"toPhase"`
	ToObservedAt   time.Time          `json:"toObservedAt"`
	FromFailure    EgressProbeFailure `json:"fromFailure,omitempty"`
	ToFailure      EgressProbeFailure `json:"toFailure,omitempty"`
}

func (e EgressSwitchEvidence) Valid() bool {
	return e.FromPhase.Valid() && e.ToPhase.Valid() && !e.FromObservedAt.IsZero() && !e.ToObservedAt.IsZero() &&
		validEgressProbeFailure(e.FromFailure) && validEgressProbeFailure(e.ToFailure)
}

// EgressSwitchObservation is one signed local decision. Blocked with an empty
// target is the managed block: the dataplane removes the group's selector
// element and its traffic is dropped, never sent through a default route.
type EgressSwitchObservation struct {
	SchemaVersion string `json:"schemaVersion"`
	TenantID      string `json:"tenantId"`
	NodeID        string `json:"nodeId"`
	NamespaceID   string `json:"namespaceId"`
	PlanHash      string `json:"planHash"`
	GroupID       string `json:"groupId"`
	// Sequence is this group's monotonic record number. It is persisted and
	// never goes backwards across a restart, so a lost or retired record
	// cannot poison later evidence.
	Sequence     uint64           `json:"sequence"`
	ObservedAt   string           `json:"observedAt"`
	FromPosition SelectorPosition `json:"fromPosition"`
	ToPosition   SelectorPosition `json:"toPosition"`
	FromEgressID string           `json:"fromEgressId"`
	ToEgressID   string           `json:"toEgressId"`
	Blocked      bool             `json:"blocked,omitempty"`
	// FromBlocked records that the previous state was the managed block. It
	// makes "block lifted onto candidate 0" distinguishable from a no-op.
	FromBlocked bool `json:"fromBlocked,omitempty"`
	// Gap marks a snapshot that replaced older queued observations for this
	// group. The control plane must not infer continuity across it.
	Gap      bool                 `json:"gap,omitempty"`
	Reason   string               `json:"reason"`
	Mode     EgressSwitchMode     `json:"mode"`
	Evidence EgressSwitchEvidence `json:"evidence"`
}

// EgressSwitchAlert is one signed alert. Alerts are observations, not
// directives; the control plane must not treat them as intent changes.
type EgressSwitchAlert struct {
	SchemaVersion string                `json:"schemaVersion"`
	TenantID      string                `json:"tenantId"`
	NodeID        string                `json:"nodeId"`
	NamespaceID   string                `json:"namespaceId"`
	PlanHash      string                `json:"planHash"`
	GroupID       string                `json:"groupId"`
	Sequence      uint64                `json:"sequence"`
	ObservedAt    string                `json:"observedAt"`
	Kind          EgressSwitchAlertKind `json:"kind"`
	Position      SelectorPosition      `json:"position"`
	EgressID      string                `json:"egressId"`
	Reason        string                `json:"reason"`
	Evidence      EgressSwitchEvidence  `json:"evidence"`
}

type SignedEgressSwitchObservation struct {
	Observation EgressSwitchObservation `json:"observation"`
	Signature   string                  `json:"signature"`
}

type SignedEgressSwitchAlert struct {
	Alert     EgressSwitchAlert `json:"alert"`
	Signature string            `json:"signature"`
}

func (o EgressSwitchObservation) Time() time.Time { return canonicalEgressSwitchTime(o.ObservedAt) }

func (a EgressSwitchAlert) Time() time.Time { return canonicalEgressSwitchTime(a.ObservedAt) }

func canonicalEgressSwitchTime(value string) time.Time {
	stamp, err := time.Parse(time.RFC3339Nano, value)
	if err != nil || stamp.UTC().Format(time.RFC3339Nano) != value {
		return time.Time{}
	}
	return stamp
}

func validEgressSwitchScope(tenant, node, namespace, planHash, group string) bool {
	return validEgressSwitchID(tenant) && validEgressSwitchID(node) && validEgressSwitchID(namespace) &&
		proofDigest(planHash) && isEgressGroupID(group)
}

// isEgressGroupID matches the selector group identity derived by the compiler:
// the first 16 lowercase hex characters of the ordered candidate digest.
func isEgressGroupID(group string) bool {
	if len(group) != 16 {
		return false
	}
	for _, ch := range group {
		if !(ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'f') {
			return false
		}
	}
	return true
}

func validEgressSwitchID(value string) bool {
	return value != "" && len(value) <= 256 && strings.TrimSpace(value) == value &&
		!strings.ContainsFunc(value, unicode.IsControl)
}

func validEgressProbeFailure(f EgressProbeFailure) bool {
	switch f {
	case EgressProbeNoFailure, EgressProbeTimedOut, EgressProbeUnreachable, EgressProbeUnexpectedStatus,
		EgressProbeCarrierDown, EgressProbeCarrierUnknown:
		return true
	}
	return false
}

func (o EgressSwitchObservation) valid() bool {
	if o.SchemaVersion != EgressSwitchObservationVersion || !validEgressSwitchScope(o.TenantID, o.NodeID, o.NamespaceID, o.PlanHash, o.GroupID) ||
		o.Sequence == 0 || o.Time().IsZero() || !o.Mode.Valid() || !o.Evidence.Valid() ||
		o.Reason == "" || len(o.Reason) > 256 {
		return false
	}
	// The record is the group's absolute state: blocked, or serving one
	// approved candidate. The source fields are informational, so a lost or
	// retired predecessor record cannot invalidate it.
	if o.Blocked {
		return o.ToEgressID == "" && o.ToPosition == 0
	}
	return o.ToEgressID != "" && o.ToPosition.ValidFor(maxEgressSwitchCandidates)
}

func (a EgressSwitchAlert) valid() bool {
	return a.SchemaVersion == EgressSwitchAlertVersion &&
		validEgressSwitchScope(a.TenantID, a.NodeID, a.NamespaceID, a.PlanHash, a.GroupID) &&
		a.Sequence != 0 && !a.Time().IsZero() && a.Kind.Valid() && a.EgressID != "" &&
		a.Reason != "" && len(a.Reason) <= 256 && a.Evidence.Valid()
}

func SignEgressSwitchObservation(o EgressSwitchObservation, key ed25519.PrivateKey) (SignedEgressSwitchObservation, error) {
	if len(key) != ed25519.PrivateKeySize || !o.valid() {
		return SignedEgressSwitchObservation{}, ErrEgressSwitch
	}
	raw, err := json.Marshal(o)
	if err != nil {
		return SignedEgressSwitchObservation{}, ErrEgressSwitch
	}
	return SignedEgressSwitchObservation{Observation: o, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, raw))}, nil
}

func SignEgressSwitchAlert(a EgressSwitchAlert, key ed25519.PrivateKey) (SignedEgressSwitchAlert, error) {
	if len(key) != ed25519.PrivateKeySize || !a.valid() {
		return SignedEgressSwitchAlert{}, ErrEgressSwitch
	}
	raw, err := json.Marshal(a)
	if err != nil {
		return SignedEgressSwitchAlert{}, ErrEgressSwitch
	}
	return SignedEgressSwitchAlert{Alert: a, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, raw))}, nil
}

func (s SignedEgressSwitchObservation) Verify(signer NodeRecoverySigner) error {
	o := s.Observation
	if o.TenantID != signer.Scope.TenantID || o.NodeID != signer.Scope.NodeID ||
		o.NamespaceID != signer.Scope.NamespaceID || !o.valid() {
		return ErrEgressSwitch
	}
	raw, err := json.Marshal(o)
	if err != nil || !verifyRoutedObservationSignature(raw, s.Signature, signer.PublicKey) {
		return ErrEgressSwitch
	}
	return nil
}

func (s SignedEgressSwitchAlert) Verify(signer NodeRecoverySigner) error {
	a := s.Alert
	if a.TenantID != signer.Scope.TenantID || a.NodeID != signer.Scope.NodeID ||
		a.NamespaceID != signer.Scope.NamespaceID || !a.valid() {
		return ErrEgressSwitch
	}
	raw, err := json.Marshal(a)
	if err != nil || !verifyRoutedObservationSignature(raw, s.Signature, signer.PublicKey) {
		return ErrEgressSwitch
	}
	return nil
}

// EgressSwitchState is the durable node-local memory of one group: where the
// selector points, when it last moved, its recent switch times for the cap, and
// any manual pin. It carries no intent; the control plane learns the position
// only from a signed observation.
type EgressSwitchState struct {
	GroupID     string           `json:"groupId"`
	PlanHash    string           `json:"planHash"`
	Position    SelectorPosition `json:"position"`
	Blocked     bool             `json:"blocked,omitempty"`
	Since       time.Time        `json:"since"`
	SwitchedAt  time.Time        `json:"switchedAt,omitempty"`
	SwitchTimes []time.Time      `json:"switchTimes,omitempty"`
	Pin         *EgressSwitchPin `json:"pin,omitempty"`
	// Sequence is the last sequence assigned to an observation or alert. It only
	// advances when a record is produced, so the control plane never sees two
	// different records claiming the same sequence.
	Sequence     uint64    `json:"sequence"`
	SuspectSince time.Time `json:"suspectSince,omitempty"`
	// AlertKinds is the set of alert conditions currently active for the
	// group. Conditions are independent: entering one does not clear another,
	// and leaving one does not suppress the rest.
	AlertKinds []EgressSwitchAlertKind `json:"alertKinds,omitempty"`
}

// InAlert reports whether one condition is currently active.
func (s EgressSwitchState) InAlert(kind EgressSwitchAlertKind) bool {
	return slices.Contains(s.AlertKinds, kind)
}

// SetAlert adds or removes one condition. It keeps a deterministic order so a
// persisted state and its signature stay stable.
func (s *EgressSwitchState) SetAlert(kind EgressSwitchAlertKind, active bool) {
	if s == nil || !kind.Valid() {
		return
	}
	index := slices.Index(s.AlertKinds, kind)
	switch {
	case active && index < 0:
		s.AlertKinds = append(s.AlertKinds, kind)
		slices.Sort(s.AlertKinds)
	case !active && index >= 0:
		s.AlertKinds = slices.Delete(s.AlertKinds, index, index+1)
	}
}

// ValidFor proves a persisted state belongs to the current published plan.
// A state from another plan, a group outside this version's approved positions,
// or a pin from a different plan is refused instead of being reused.
func (s EgressSwitchState) ValidFor(planHash string, candidates int) bool {
	if !isEgressGroupID(s.GroupID) || !proofDigest(s.PlanHash) || s.PlanHash != planHash ||
		s.Since.IsZero() || s.Sequence == 0 || candidates <= 0 {
		return false
	}
	if s.Blocked {
		// A pin may stay recorded while the group is blocked: it is the
		// operator's choice to resume when a candidate returns.
		return s.Position == 0 && (s.Pin == nil || s.Pin.ValidFor(s.GroupID, s.PlanHash, candidates))
	}
	if !s.Position.ValidFor(candidates) {
		return false
	}
	if s.Pin != nil && !s.Pin.ValidFor(s.GroupID, s.PlanHash, candidates) {
		return false
	}
	for _, kind := range s.AlertKinds {
		if !kind.Valid() {
			return false
		}
	}
	return len(s.SwitchTimes) <= int(EgressSwitchMaxPerLimit) &&
		!slices.ContainsFunc(s.SwitchTimes, func(at time.Time) bool { return at.IsZero() })
}

const EgressSwitchConflictVersion = "switchyard.egress-switch-conflict.v1"

// EgressSwitchConflict reports a selector element the node never chose. The
// control plane must treat it as external drift, not as an authorized local
// switch, and must not rewrite intent to match it.
type EgressSwitchConflict struct {
	SchemaVersion    string           `json:"schemaVersion"`
	TenantID         string           `json:"tenantId"`
	NodeID           string           `json:"nodeId"`
	NamespaceID      string           `json:"namespaceId"`
	PlanHash         string           `json:"planHash"`
	GroupID          string           `json:"groupId"`
	ObservedAt       string           `json:"observedAt"`
	ExpectedPosition SelectorPosition `json:"expectedPosition"`
	ObservedPosition SelectorPosition `json:"observedPosition"`
	// ExpectedBlocked and ObservedBlocked distinguish "the node's own managed
	// block" from "an element at position 0", which are different states.
	ExpectedBlocked bool `json:"expectedBlocked,omitempty"`
	ObservedBlocked bool `json:"observedBlocked,omitempty"`
	// NativeDigest identifies the unapproved element read from the kernel. It
	// is evidence, not proof that the element is safe.
	NativeDigest string `json:"nativeConflictSha256"`
}

type SignedEgressSwitchConflict struct {
	Conflict  EgressSwitchConflict `json:"conflict"`
	Signature string               `json:"signature"`
}

func (c EgressSwitchConflict) Time() time.Time { return canonicalEgressSwitchTime(c.ObservedAt) }

func (c EgressSwitchConflict) valid() bool {
	if c.SchemaVersion != EgressSwitchConflictVersion ||
		!validEgressSwitchScope(c.TenantID, c.NodeID, c.NamespaceID, c.PlanHash, c.GroupID) ||
		c.Time().IsZero() || !proofDigest(c.NativeDigest) {
		return false
	}
	if c.ObservedBlocked != c.ExpectedBlocked {
		return true
	}
	return c.ObservedBlocked && c.ObservedPosition == 0 || c.ObservedPosition != c.ExpectedPosition
}

func SignEgressSwitchConflict(c EgressSwitchConflict, key ed25519.PrivateKey) (SignedEgressSwitchConflict, error) {
	if len(key) != ed25519.PrivateKeySize || !c.valid() {
		return SignedEgressSwitchConflict{}, ErrEgressSwitch
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return SignedEgressSwitchConflict{}, ErrEgressSwitch
	}
	return SignedEgressSwitchConflict{Conflict: c, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, raw))}, nil
}

func (s SignedEgressSwitchConflict) Verify(signer NodeRecoverySigner) error {
	c := s.Conflict
	if c.TenantID != signer.Scope.TenantID || c.NodeID != signer.Scope.NodeID ||
		c.NamespaceID != signer.Scope.NamespaceID || !c.valid() {
		return ErrEgressSwitch
	}
	raw, err := json.Marshal(c)
	if err != nil || !verifyRoutedObservationSignature(raw, s.Signature, signer.PublicKey) {
		return ErrEgressSwitch
	}
	return nil
}

const EgressSwitchDirectiveVersion = "switchyard.egress-switch-directive.v1"

var ErrEgressSwitchDirective = errors.New("invalid egress switch directive")

// maxEgressSwitchCandidates bounds the approved candidate count a directive
// may address. It is the same limit the compiler publishes.
const maxEgressSwitchCandidates = MaxLinuxRoutedEgresses

// EgressSwitchGroupDirective is one authorized operator command for one policy
// group: the switching mode, the switch cap and an optional manual pin or its
// revocation. It is signed by the control plane, verified by the node against
// its trusted signer, then persisted locally. A new plan invalidates it.
type EgressSwitchGroupDirective struct {
	SchemaVersion string `json:"schemaVersion"`
	TenantID      string `json:"tenantId"`
	NodeID        string `json:"nodeId"`
	NamespaceID   string `json:"namespaceId"`
	PlanHash      string `json:"planHash"`
	GroupID       string `json:"groupId"`
	// Version is assigned by the control plane and increases per group. A node
	// accepts only a strictly newer version, so a replayed or reordered
	// directive can never undo a newer choice.
	Version   uint64                `json:"version"`
	Directive EgressSwitchDirective `json:"directive"`
	// Pin is the manual choice in force, or nil. Clear revokes any persisted
	// pin, so releasing a choice needs no separate command.
	Pin         *EgressSwitchPin `json:"pin,omitempty"`
	Clear       bool             `json:"clear,omitempty"`
	OperationID string           `json:"operationId"`
	IssuedAt    string           `json:"issuedAt"`
	ExpiresAt   string           `json:"expiresAt"`
}

func (d EgressSwitchGroupDirective) Valid() bool {
	issued, expires := canonicalEgressSwitchTime(d.IssuedAt), canonicalEgressSwitchTime(d.ExpiresAt)
	if d.SchemaVersion != EgressSwitchDirectiveVersion ||
		!validEgressSwitchScope(d.TenantID, d.NodeID, d.NamespaceID, d.PlanHash, d.GroupID) ||
		!d.Directive.Valid() || d.Version == 0 || !validEgressSwitchID(d.OperationID) || issued.IsZero() || !expires.After(issued) ||
		expires.Sub(issued) > time.Hour {
		return false
	}
	if d.Clear {
		return d.Pin == nil
	}
	if d.Pin == nil {
		return true
	}
	return d.Pin.ValidFor(d.GroupID, d.PlanHash, maxEgressSwitchCandidates) && !d.Pin.IssuedAt.IsZero()
}

// RecoveryScope is the node this directive addresses.
func (d EgressSwitchGroupDirective) RecoveryScope() NodeRecoveryScope {
	return NodeRecoveryScope{TenantID: d.TenantID, NodeID: d.NodeID, NamespaceID: d.NamespaceID}
}

// ValidAt additionally requires the directive to be inside its window.
func (d EgressSwitchGroupDirective) ValidAt(now time.Time) bool {
	return d.Valid() && !now.Before(canonicalEgressSwitchTime(d.IssuedAt)) &&
		now.Before(canonicalEgressSwitchTime(d.ExpiresAt))
}

type SignedEgressSwitchGroupDirective struct {
	Directive EgressSwitchGroupDirective `json:"directive"`
	Signature string                     `json:"signature"`
}

func SignEgressSwitchGroupDirective(d EgressSwitchGroupDirective, key ed25519.PrivateKey) (SignedEgressSwitchGroupDirective, error) {
	if len(key) != ed25519.PrivateKeySize || !d.Valid() {
		return SignedEgressSwitchGroupDirective{}, ErrEgressSwitchDirective
	}
	raw, err := json.Marshal(d)
	if err != nil {
		return SignedEgressSwitchGroupDirective{}, ErrEgressSwitchDirective
	}
	return SignedEgressSwitchGroupDirective{Directive: d, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, raw))}, nil
}

func (s SignedEgressSwitchGroupDirective) Verify(signer NodeRecoverySigner) error {
	public, _, err := NodeRecoveryPublicKey(signer.PublicKey)
	if err != nil || !s.Directive.Valid() {
		return ErrEgressSwitchDirective
	}
	raw, err := json.Marshal(s.Directive)
	if err != nil {
		return ErrEgressSwitchDirective
	}
	signature, err := base64.RawURLEncoding.DecodeString(s.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize ||
		base64.RawURLEncoding.EncodeToString(signature) != s.Signature ||
		!ed25519.Verify(public, raw, signature) {
		return ErrEgressSwitchDirective
	}
	return nil
}
