package domain

import (
	"net/netip"
	"strings"
	"time"
	"unicode"
)

// Egress probe defaults mirror the retired tun_controller: probe every 10s,
// three consecutive failures declare the egress down, recovery needs six
// consecutive successes within 120s and at least 120s since the egress last
// left healthy. The timeout is the probe's own deadline and must fit inside
// one interval so probes never overlap.
const (
	DefaultEgressProbeInterval          = 10 * time.Second
	DefaultEgressProbeTimeout           = 5 * time.Second
	DefaultEgressProbeRecoveryWindow    = 120 * time.Second
	DefaultEgressProbeMinDwell          = 120 * time.Second
	DefaultEgressProbeFailureThreshold  = uint32(3)
	DefaultEgressProbeRecoverySuccesses = uint32(6)
)

// Bounds keep a registered probe schedule feasible and bounded. Values outside
// them are refused rather than silently clamped.
const (
	EgressProbeMinInterval          = 100 * time.Millisecond
	EgressProbeMaxInterval          = time.Hour
	EgressProbeMinTimeout           = 100 * time.Millisecond
	EgressProbeMaxTimeout           = time.Minute
	EgressProbeMaxRecoveryWindow    = 24 * time.Hour
	EgressProbeMaxMinDwell          = 24 * time.Hour
	EgressProbeMaxFailureThreshold  = uint32(100)
	EgressProbeMaxRecoverySuccesses = uint32(100)
	EgressProbeMaxLatency           = 5 * time.Minute
	EgressProbeMaxPathBytes         = 256
)

type EgressProbeMethod string

const (
	// EgressProbeTCP only proves that a TCP connection to the fixed target
	// completed.
	EgressProbeTCP EgressProbeMethod = "tcp"
	// EgressProbeHTTP requires an HTTP GET that answers exactly 204.
	EgressProbeHTTP EgressProbeMethod = "http"
)

// EgressProbeFailure classifies an unsuccessful probe. It is evidence to show
// the operator; it never replaces the health state machine's decision.
type EgressProbeFailure string

const (
	EgressProbeNoFailure        EgressProbeFailure = ""
	EgressProbeTimedOut         EgressProbeFailure = "timed-out"
	EgressProbeUnreachable      EgressProbeFailure = "unreachable"
	EgressProbeUnexpectedStatus EgressProbeFailure = "unexpected-status"
	// EgressProbeCarrierDown means the kernel reports no carrier (including an
	// administratively down device), so no probe was attempted.
	EgressProbeCarrierDown EgressProbeFailure = "carrier-down"
	// EgressProbeCarrierUnknown means the carrier could not be read, for
	// example because the device disappeared. It is reported explicitly
	// instead of being treated as carrier up.
	EgressProbeCarrierUnknown EgressProbeFailure = "carrier-unknown"
)

// EgressProbeConfig is one egress's operator-registered probe target and
// thresholds. Target is a literal IP address; nothing here is resolved
// through DNS. The caller persists registration; this type only validates it.
type EgressProbeConfig struct {
	Target            netip.Addr        `json:"target"`
	Port              uint16            `json:"port"`
	Path              string            `json:"path,omitempty"`
	Method            EgressProbeMethod `json:"method"`
	Interval          time.Duration     `json:"interval"`
	Timeout           time.Duration     `json:"timeout"`
	FailureThreshold  uint32            `json:"failureThreshold"`
	RecoverySuccesses uint32            `json:"recoverySuccesses"`
	RecoveryWindow    time.Duration     `json:"recoveryWindow"`
	MinDwell          time.Duration     `json:"minDwell"`
}

// DefaultEgressProbeConfig returns the tun_controller-equivalent thresholds
// with an empty target; the operator still registers target, port and method.
func DefaultEgressProbeConfig() EgressProbeConfig {
	return EgressProbeConfig{
		Method:            EgressProbeHTTP,
		Path:              "/",
		Interval:          DefaultEgressProbeInterval,
		Timeout:           DefaultEgressProbeTimeout,
		FailureThreshold:  DefaultEgressProbeFailureThreshold,
		RecoverySuccesses: DefaultEgressProbeRecoverySuccesses,
		RecoveryWindow:    DefaultEgressProbeRecoveryWindow,
		MinDwell:          DefaultEgressProbeMinDwell,
	}
}

func (c EgressProbeConfig) Valid() bool {
	if !c.Target.IsValid() || c.Target.Zone() != "" || c.Target.Is4In6() || c.Target.IsUnspecified() ||
		c.Target.IsMulticast() || c.Port == 0 || c.Method != EgressProbeTCP && c.Method != EgressProbeHTTP ||
		c.Interval < EgressProbeMinInterval || c.Interval > EgressProbeMaxInterval ||
		c.Timeout < EgressProbeMinTimeout || c.Timeout > EgressProbeMaxTimeout || c.Timeout > c.Interval ||
		c.FailureThreshold == 0 || c.FailureThreshold > EgressProbeMaxFailureThreshold ||
		c.RecoverySuccesses == 0 || c.RecoverySuccesses > EgressProbeMaxRecoverySuccesses ||
		c.RecoveryWindow < c.Interval || c.RecoveryWindow > EgressProbeMaxRecoveryWindow ||
		c.MinDwell < 0 || c.MinDwell > EgressProbeMaxMinDwell {
		return false
	}
	// A window shorter than the successes it must contain can never recover.
	if uint64(c.RecoveryWindow) < uint64(c.RecoverySuccesses-1)*uint64(c.Interval) {
		return false
	}
	switch c.Method {
	case EgressProbeHTTP:
		return c.Path == "" || validEgressProbePath(c.Path)
	case EgressProbeTCP:
		return c.Path == ""
	}
	return false
}

func validEgressProbePath(path string) bool {
	if len(path) > EgressProbeMaxPathBytes || !strings.HasPrefix(path, "/") || strings.ContainsRune(path, '#') {
		return false
	}
	return !strings.ContainsFunc(path, func(ch rune) bool { return unicode.IsControl(ch) || unicode.IsSpace(ch) })
}

// EgressProbeResult is one timestamped probe observation. CarrierUp is the
// device's carrier precondition; Reachable is the probe outcome. Carrier up
// alone never implies Reachable.
type EgressProbeResult struct {
	ObservedAt time.Time          `json:"observedAt"`
	CarrierUp  bool               `json:"carrierUp"`
	Reachable  bool               `json:"reachable"`
	Latency    time.Duration      `json:"latency"`
	Failure    EgressProbeFailure `json:"failure,omitempty"`
}

func (r EgressProbeResult) Valid() bool {
	if r.ObservedAt.IsZero() || r.Latency < 0 || r.Latency > EgressProbeMaxLatency {
		return false
	}
	if r.Reachable {
		return r.CarrierUp && r.Failure == EgressProbeNoFailure
	}
	switch r.Failure {
	case EgressProbeTimedOut, EgressProbeUnreachable, EgressProbeUnexpectedStatus:
		return r.CarrierUp
	case EgressProbeCarrierDown, EgressProbeCarrierUnknown:
		return !r.CarrierUp
	default:
		return false
	}
}

// EgressHealthPhase is the state machine phase of one egress.
//
// A fault is declared only by down (failure threshold reached, or carrier
// down) and by recovering (a faulted egress that has not yet proven itself).
// suspect carries degraded evidence without a declared fault: it must not be
// read as a fault, or one failed probe would bypass the registered failure
// threshold. Only healthy is proven usable after a fault.
type EgressHealthPhase string

const (
	EgressHealthHealthy    EgressHealthPhase = "healthy"
	EgressHealthSuspect    EgressHealthPhase = "suspect"
	EgressHealthDown       EgressHealthPhase = "down"
	EgressHealthRecovering EgressHealthPhase = "recovering"
)

// EgressHealthState is the current health of one egress and its latest probe
// evidence. It is a local observation: it never overrides etcd intent.
type EgressHealthState struct {
	EgressID   string            `json:"egressId"`
	Phase      EgressHealthPhase `json:"phase"`
	LastResult EgressProbeResult `json:"lastResult"`
	ChangedAt  time.Time         `json:"changedAt"`
}

func (s EgressHealthState) Valid() bool {
	if !validEgressHealthID(s.EgressID) || !s.Phase.Valid() {
		return false
	}
	return s.LastResult.ObservedAt.IsZero() || s.LastResult.Valid()
}

func (p EgressHealthPhase) Valid() bool {
	switch p {
	case EgressHealthHealthy, EgressHealthSuspect, EgressHealthDown, EgressHealthRecovering:
		return true
	}
	return false
}

func validEgressHealthID(id string) bool {
	return id != "" && len(id) <= 256 && strings.TrimSpace(id) == id &&
		!strings.ContainsFunc(id, unicode.IsControl)
}
