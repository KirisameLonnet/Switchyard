package controller

import "time"

// EgressDirectiveRequest is one operator choice for a node's local selector.
// It names the exact published plan, so the directive the node applies cannot
// outlive its version.
type EgressDirectiveRequest struct {
	TenantID    string
	NodeID      string
	NamespaceID string
	GroupID     string
	PlanHash    string
	// EgressID is the pinned candidate; empty for release.
	EgressID string
	// MaxSwitches and SwitchWindow carry a limit; zero for pin and release.
	MaxSwitches  uint32
	SwitchWindow time.Duration
	Cooldown     time.Duration
	// CeilingEgressID is the highest-priority candidate automatic switching may
	// use; empty for no ceiling.
	CeilingEgressID string
	ActorID         string
	RequestID       string
}
