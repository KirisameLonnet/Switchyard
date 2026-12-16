package domain

import "time"

// The console egress page groups published selector candidates by node and
// namespace and joins them with the evidence nodes signed. It carries display
// names only where an operator registered one; raw plan hashes and selector
// identities stay internal and never reach the page as primary labels.

// EgressHealthEgress is one approved candidate with its latest signed probe
// evidence. Phase is the node's state-machine phase, not a control-plane guess.
type EgressHealthEgress struct {
	EgressID   string
	Alias      string
	Phase      EgressHealthPhase
	Latency    time.Duration
	ObservedAt string
	Failure    EgressProbeFailure
	Position   SelectorPosition
	CarrierUp  bool
}

// EgressHealthSwitch is one authorized local switch, already described in
// operator terms by the node's own observation.
type EgressHealthSwitch struct {
	At         string
	FromEgress string
	ToEgress   string
	// Blocked marks a switch into the managed block, which names no egress.
	Blocked bool
	// Gap marks a snapshot that replaced older queued observations.
	Gap      bool
	Reason   string
	Mode     EgressSwitchMode
	Evidence EgressSwitchEvidence
}

// EgressHealthAlert is one signed alert the node raised.
type EgressHealthAlert struct {
	At       string
	Kind     EgressSwitchAlertKind
	EgressID string
	Reason   string
}

// EgressHealthDrift is an unauthorized selector change the node reported.
type EgressHealthDrift struct {
	ObservedAt       string
	ExpectedPosition SelectorPosition
	ObservedPosition SelectorPosition
	ExpectedEgress   string
	ObservedEgress   string
}

// EgressHealthGroup is one published policy group's local selector.
type EgressHealthGroup struct {
	// GroupID is the compiler's selector identity; the page uses it only as a
	// request key, never as a label.
	GroupID   string
	Title     string
	PlanHash  string
	Egresses  []EgressHealthEgress
	Effective string
	Mode      EgressSwitchMode
	Blocked   bool
	Switches  []EgressHealthSwitch
	Alerts    []EgressHealthAlert
	Drift     *EgressHealthDrift
	// LastObservedAt is the last authorized observation; Gap marks that
	// observation as not continuous with earlier evidence.
	LastObservedAt string
	Gap            bool
}

// EgressHealthNamespace groups one namespace's selectors.
type EgressHealthNamespace struct {
	NamespaceID string
	Alias       string
	Groups      []EgressHealthGroup
}

// EgressHealthNode groups one node's namespaces.
type EgressHealthNode struct {
	NodeID     string
	Alias      string
	Namespaces []EgressHealthNamespace
}

// EgressHealthView is the tenant's console page: every authorized node's
// published selectors with their signed evidence. Complete is false when a
// record could not be verified, so a missing node is not reported as healthy.
type EgressHealthView struct {
	TenantID              string
	AuthorizationRevision uint64
	Nodes                 []EgressHealthNode
	Complete              bool
}
