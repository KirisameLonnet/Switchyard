// Package domain contains types shared by the policy and compiler layers.
package domain

import "net/netip"

// Flow contains the packet fields supported by the current policy evaluator.
// It does not assert the identity of the packet's ingress subject. Nil
// protocol or port indicates an unknown field, not a zero value.
type Flow struct {
	Source          netip.Addr
	Destination     netip.Addr
	Protocol        *uint8
	DestinationPort *uint16
}

// PortRange includes both endpoints.
type PortRange struct {
	First uint16
	Last  uint16
}

// Match combines populated fields with AND. Values within a field are ORed.
// A Negate flag negates the result for its corresponding nonempty field.
type Match struct {
	Sources                []netip.Prefix
	NegateSources          bool
	Destinations           []netip.Prefix
	NegateDestinations     bool
	Protocols              []uint8
	NegateProtocols        bool
	DestinationPorts       []PortRange
	NegateDestinationPorts bool
}

type ActionKind string

const (
	ActionRoute ActionKind = "route"
	ActionBlock ActionKind = "block"
)

// Action defines the complete route choice. Alternatives are tried in order.
type Action struct {
	Kind         ActionKind
	Egress       string
	Alternatives []string
}

type Rule struct {
	ID     string
	Order  int64
	Match  Match
	Action Action
}

// Policy is the already-resolved policy bound to one ingress subject. Default
// is required and is considered only if no rule matches.
type Policy struct {
	Rules   []Rule
	Default *Action
}

type DecisionReason string

const (
	ReasonRouted      DecisionReason = "routed"
	ReasonBlocked     DecisionReason = "blocked"
	ReasonUnavailable DecisionReason = "egress-unavailable"
)

// Decision is a policy result, not proof of path reachability or authorization.
type Decision struct {
	RuleID  string // Empty when Default was selected.
	Default bool
	Action  ActionKind
	Egress  string
	Reason  DecisionReason
	Tried   []string
}
