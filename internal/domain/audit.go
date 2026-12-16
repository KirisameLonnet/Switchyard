package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	AuthOperationAuditList = "audit.list-events"
	AuthOperationAuditGet  = "audit.get-event"
)

type AuditResult string

const (
	AuditCommitted AuditResult = "committed"
	AuditRejected  AuditResult = "rejected"
	AuditUnknown   AuditResult = "unknown"
)

type AuditMutation string

const (
	AuditIntent             AuditMutation = "intent"
	AuditRoleBinding        AuditMutation = "role-binding"
	AuditObjectLibrary      AuditMutation = "object-library"
	AuditEgressTarget       AuditMutation = "egress-target"
	AuditClientRegistration AuditMutation = "client-registration"
	// AuditEgressDirective records an operator command to one policy group's
	// switching mode, cap or manual choice. It is a local choice, not a Work:
	// it names its node and its operation instead of a revision, and it must be
	// valid under the same shape the console's directive path publishes.
	AuditEgressDirective AuditMutation = "egress-directive"
	// AuditConflictResolution records an operator decision on a cross-site
	// replication conflict. The resource is the conflicted resource (or key)
	// group; the decision is in Resolution and the exact conflicting versions are
	// in CandidateDigest.
	AuditConflictResolution AuditMutation = "conflict-resolution"
)

type AuditAuthorization struct {
	AuthorityEpoch string `json:"authority_epoch"`
	Generation     uint64 `json:"generation"`
	Revision       uint64 `json:"revision"`
	StateDigest    string `json:"state_digest"`
	PolicyVersion  string `json:"policy_version"`
	PolicyDigest   string `json:"policy_digest"`
	Allowed        bool   `json:"allowed"`
}

type AuditFault struct {
	Code   string `json:"code"`
	Field  string `json:"field,omitempty"`
	NodeID string `json:"node_id,omitempty"`
}

type AuditEvent struct {
	ID               string              `json:"id"`
	TenantID         string              `json:"tenant_id"`
	ResourceID       string              `json:"resource_id"`
	ActorID          string              `json:"actor_id"`
	RequestID        string              `json:"request_id"`
	RequestDigest    string              `json:"request_digest"`
	Mutation         AuditMutation       `json:"mutation,omitempty"`
	Result           AuditResult         `json:"result"`
	Authorization    *AuditAuthorization `json:"authorization,omitempty"`
	BaselineRevision *uint64             `json:"baseline_revision,omitempty"`
	Revision         uint64              `json:"revision,omitempty"`
	WorkID           string              `json:"work_id,omitempty"`
	CandidateDigest  string              `json:"candidate_digest"`
	PlanHash         string              `json:"plan_hash,omitempty"`
	ArtifactDigest   string              `json:"artifact_digest,omitempty"`
	Fault            *AuditFault         `json:"fault,omitempty"`
	OccurredAt       string              `json:"occurred_at,omitempty"`
	NodeID           string              `json:"node_id,omitempty"`
	SubjectID        string              `json:"subject_id,omitempty"`
	PolicyResourceID string              `json:"policy_resource_id,omitempty"`
	// Resolution is keep-local, adopt-remote or rewrite for a conflict resolution.
	Resolution string `json:"resolution,omitempty"`
}

func AuditEventIDValid(id string) bool {
	for _, prefix := range []string{"work-", "attempt-", "event-"} {
		if tail, ok := strings.CutPrefix(id, prefix); ok {
			return auditDigest(tail)
		}
	}
	return false
}

// AuditAttemptID deduplicates an exact observed rejection across replicas.
func AuditAttemptID(event AuditEvent) string {
	event.ID, event.OccurredAt = "", ""
	raw, _ := json.Marshal(event)
	digest := sha256.Sum256(raw)
	return "attempt-" + hex.EncodeToString(digest[:])
}

func AuditOperationID(event AuditEvent) string {
	raw, _ := json.Marshal([5]string{event.TenantID, event.ResourceID, event.ActorID, event.RequestID, string(event.Mutation)})
	digest := sha256.Sum256(raw)
	return "event-" + hex.EncodeToString(digest[:])
}

func (event AuditEvent) Valid() bool {
	for _, id := range []string{event.TenantID, event.ResourceID, event.ActorID, event.RequestID} {
		if !auditID(id) {
			return false
		}
	}
	if !AuditEventIDValid(event.ID) || !auditDigest(event.RequestDigest) || !auditDigest(event.CandidateDigest) ||
		event.PlanHash != "" && !auditDigest(event.PlanHash) || event.ArtifactDigest != "" && !auditDigest(event.ArtifactDigest) {
		return false
	}
	switch event.Mutation {
	case AuditEgressDirective:
		if event.NodeID != event.ResourceID || event.OccurredAt == "" || event.PolicyResourceID != "" ||
			event.Revision != 0 || event.WorkID != "" || event.BaselineRevision != nil ||
			event.PlanHash != "" || event.ArtifactDigest != "" || !inventoryID(event.NodeID) {
			return false
		}
		if event.Result == AuditCommitted {
			if event.ID != AuditOperationID(event) || event.Fault != nil ||
				event.Authorization != nil && !event.Authorization.Allowed {
				return false
			}
		} else if event.Result != AuditRejected || event.ID != AuditAttemptID(event) ||
			event.Fault == nil || !auditID(event.Fault.Code) || event.Fault.Field != "" || event.Fault.NodeID != "" {
			return false
		}
	case AuditConflictResolution:
		if event.OccurredAt == "" || event.NodeID != "" || event.SubjectID != "" || event.PolicyResourceID != "" ||
			event.Revision != 0 || event.WorkID != "" || event.BaselineRevision != nil ||
			event.PlanHash != "" || event.ArtifactDigest != "" || !conflictResolutionChoice(event.Resolution) {
			return false
		}
		if event.Result == AuditCommitted {
			if event.ID != AuditOperationID(event) || event.Fault != nil {
				return false
			}
		} else if event.Result != AuditRejected || event.ID != AuditAttemptID(event) ||
			event.Fault == nil || !auditID(event.Fault.Code) || event.Fault.Field != "" || event.Fault.NodeID != "" {
			return false
		}
	case AuditIntent, AuditRoleBinding, AuditObjectLibrary, AuditEgressTarget, AuditClientRegistration:
	case "":
		if event.Result != AuditCommitted || event.Authorization != nil || event.BaselineRevision != nil {
			return false
		}
	default:
		return false
	}
	if a := event.Authorization; a != nil && (!auditID(a.AuthorityEpoch) || a.Generation == 0 || a.Revision == 0 ||
		!auditDigest(a.StateDigest) || !auditID(a.PolicyVersion) || !auditDigest(a.PolicyDigest)) {
		return false
	}
	if event.OccurredAt != "" {
		occurred, err := time.Parse(time.RFC3339Nano, event.OccurredAt)
		if err != nil || occurred.UTC().Format(time.RFC3339Nano) != event.OccurredAt {
			return false
		}
	}
	for _, value := range []string{event.NodeID, event.SubjectID, event.PolicyResourceID} {
		if value != "" && !inventoryID(value) {
			return false
		}
	}
	if event.Mutation == AuditClientRegistration {
		return event.Result == AuditCommitted && event.ID == AuditOperationID(event) && event.NodeID == event.ResourceID && event.SubjectID != "" &&
			event.OccurredAt != "" && event.PolicyResourceID == "" && event.Revision == 0 && event.WorkID == "" && event.BaselineRevision == nil &&
			event.PlanHash == "" && event.ArtifactDigest == "" && event.Fault == nil && (event.Authorization == nil || event.Authorization.Allowed)
	}
	if event.Mutation == AuditEgressDirective || event.Mutation == AuditConflictResolution {
		return true
	}
	switch event.Result {
	case AuditCommitted:
		return event.ID == event.WorkID && strings.HasPrefix(event.ID, "work-") && event.Revision != 0 &&
			(event.BaselineRevision == nil || *event.BaselineRevision == event.Revision-1) &&
			(event.Authorization == nil || event.Authorization.Allowed) && event.Fault == nil &&
			(event.PlanHash == "") == (event.ArtifactDigest == "")
	case AuditRejected, AuditUnknown:
		return event.ID == AuditAttemptID(event) && event.Revision == 0 && event.WorkID == "" &&
			event.BaselineRevision != nil && event.ArtifactDigest == "" && event.Fault != nil &&
			auditID(event.Fault.Code) && len(event.Fault.Field) <= 160 && len(event.Fault.NodeID) <= 160
	default:
		return false
	}
}

func auditDigest(value string) bool {
	if len(value) != sha256.Size*2 || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func auditID(value string) bool {
	return len(value) <= 1024 && utf8.ValidString(value) && strings.TrimSpace(value) != ""
}

func conflictResolutionChoice(value string) bool {
	return value == "keep-local" || value == "adopt-remote" || value == "rewrite"
}
