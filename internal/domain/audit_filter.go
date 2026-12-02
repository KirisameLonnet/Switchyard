package domain

import "time"

type AuditFilters struct {
	SubjectID        string
	NodeID           string
	PolicyResourceID string
	ActorID          string
	From             time.Time
	To               time.Time
	Result           AuditResult
}

func (f AuditFilters) Valid() bool {
	for _, id := range []string{f.SubjectID, f.NodeID, f.PolicyResourceID, f.ActorID} {
		if id != "" && !inventoryID(id) {
			return false
		}
	}
	return (f.Result == "" || f.Result == AuditCommitted || f.Result == AuditRejected || f.Result == AuditUnknown) &&
		(f.From.IsZero() || f.To.IsZero() || f.From.Before(f.To))
}

func (f AuditFilters) Matches(event AuditEvent) bool {
	if f.SubjectID != "" && f.SubjectID != event.SubjectID || f.ActorID != "" && f.ActorID != event.ActorID ||
		f.Result != "" && f.Result != event.Result || f.NodeID != "" && f.NodeID != event.NodeID && (event.Fault == nil || f.NodeID != event.Fault.NodeID) {
		return false
	}
	policy := event.PolicyResourceID
	if policy == "" && (event.Mutation == AuditIntent || event.Mutation == "" && ValidPolicyPackageScope(event.TenantID, event.ResourceID)) {
		policy = event.ResourceID
	}
	if f.PolicyResourceID != "" && f.PolicyResourceID != policy {
		return false
	}
	if !f.From.IsZero() || !f.To.IsZero() {
		at, err := time.Parse(time.RFC3339Nano, event.OccurredAt)
		if err != nil || !f.From.IsZero() && at.Before(f.From) || !f.To.IsZero() && !at.Before(f.To) {
			return false
		}
	}
	return true
}
