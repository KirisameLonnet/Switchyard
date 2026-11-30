package work

import (
	"encoding/hex"
	"time"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

func bindingStatusDigest(value string) bool {
	raw, err := hex.DecodeString(value)
	return err == nil && len(raw) == 32 && hex.EncodeToString(raw) == value
}

func roleBindingWorkResponse(s *domain.RoleBindingWorkStatus, revision uint64) (*v1.RoleBindingInstallationStatus, bool) {
	if s == nil {
		return nil, true
	}
	unknown := domain.RoleBindingWorkStatus{Phase: domain.RoleBindingWorkUnknown, NativeHealth: domain.RoleBindingHealthUnknown}
	if *s == unknown {
		return &v1.RoleBindingInstallationStatus{Phase: v1.RoleBindingInstallationPhase_ROLE_BINDING_INSTALLATION_PHASE_UNKNOWN, NativeHealth: v1.RoleBindingNativeHealth_ROLE_BINDING_NATIVE_HEALTH_UNKNOWN}, true
	}
	if s.DesiredRevision < revision || revision == 0 || !validID(s.NodeID) || !validID(s.NamespaceID) ||
		s.AssignedRevision > s.DesiredRevision || s.ConfirmedRevision > s.AssignedRevision {
		return nil, false
	}
	out := &v1.RoleBindingInstallationStatus{DesiredRevision: s.DesiredRevision, AssignedRevision: s.AssignedRevision, ConfirmedRevision: s.ConfirmedRevision, NodeId: s.NodeID, NamespaceId: s.NamespaceID,
		ObservedDigest: s.ObservedDigest, ReceiptDigest: s.ReceiptDigest, NativeObservedAt: s.NativeObservedAt, NativeDigest: s.NativeDigest}
	switch s.Phase {
	case domain.RoleBindingWorkAwaiting:
		if s.DesiredRevision != revision || s.ConfirmedRevision >= revision {
			return nil, false
		}
		out.Phase = v1.RoleBindingInstallationPhase_ROLE_BINDING_INSTALLATION_PHASE_AWAITING_CONFIRMATION
	case domain.RoleBindingWorkConfirmed:
		if s.DesiredRevision != revision || s.ConfirmedRevision != revision {
			return nil, false
		}
		out.Phase = v1.RoleBindingInstallationPhase_ROLE_BINDING_INSTALLATION_PHASE_CONFIRMED
	case domain.RoleBindingWorkSuperseded:
		if s.DesiredRevision <= revision {
			return nil, false
		}
		out.Phase = v1.RoleBindingInstallationPhase_ROLE_BINDING_INSTALLATION_PHASE_SUPERSEDED
	default:
		return nil, false
	}
	if s.ConfirmedRevision == 0 {
		if s.ObservedDigest != "" || s.ReceiptDigest != "" || s.NativeHealth != domain.RoleBindingHealthUnobserved {
			return nil, false
		}
	} else if !bindingStatusDigest(s.ObservedDigest) || !bindingStatusDigest(s.ReceiptDigest) {
		return nil, false
	}
	if s.NativeObservedAt != "" {
		at, err := time.Parse(time.RFC3339Nano, s.NativeObservedAt)
		if err != nil || at.UTC().Format(time.RFC3339Nano) != s.NativeObservedAt {
			return nil, false
		}
	}
	switch s.NativeHealth {
	case domain.RoleBindingHealthUnobserved:
		if s.NativeObservedAt != "" || s.NativeDigest != "" {
			return nil, false
		}
		out.NativeHealth = v1.RoleBindingNativeHealth_ROLE_BINDING_NATIVE_HEALTH_UNOBSERVED
	case domain.RoleBindingHealthFresh, domain.RoleBindingHealthStale, domain.RoleBindingHealthConflicted:
		if s.NativeObservedAt == "" || s.ConfirmedRevision == 0 || !bindingStatusDigest(s.NativeDigest) || (s.NativeHealth == domain.RoleBindingHealthConflicted) == (s.NativeDigest == s.ObservedDigest) {
			return nil, false
		}
		out.NativeHealth = map[domain.RoleBindingNativeHealth]v1.RoleBindingNativeHealth{domain.RoleBindingHealthFresh: v1.RoleBindingNativeHealth_ROLE_BINDING_NATIVE_HEALTH_FRESH, domain.RoleBindingHealthStale: v1.RoleBindingNativeHealth_ROLE_BINDING_NATIVE_HEALTH_STALE, domain.RoleBindingHealthConflicted: v1.RoleBindingNativeHealth_ROLE_BINDING_NATIVE_HEALTH_CONFLICTED}[s.NativeHealth]
	case domain.RoleBindingHealthUnknown:
		if s.NativeObservedAt == "" || s.ConfirmedRevision == 0 || s.NativeDigest != "" {
			return nil, false
		}
		out.NativeHealth = v1.RoleBindingNativeHealth_ROLE_BINDING_NATIVE_HEALTH_UNKNOWN
	default:
		return nil, false
	}
	return out, true
}
