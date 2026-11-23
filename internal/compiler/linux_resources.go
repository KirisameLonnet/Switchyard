package compiler

import (
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"switchyard/internal/domain"
)

// MaxLinuxResourceEntries bounds each supplied snapshot. No platform probing,
// reservation or allocation occurs in this package.
const MaxLinuxResourceEntries = 4096

// PreflightLinuxResource compares one claim with complete, caller-verified
// lease and observation snapshots for the same node/network namespace. The
// caller must establish snapshot integrity, provenance, freshness, complete
// coverage of all tenants and third-party users, owner attribution and every
// SourceVisible disclosure decision. This function verifies only input shape
// and the assertions supplied to it.
//
// Packet and connection marks conservatively share one mask competition
// domain across IP families. Route table IDs and RPDB priorities compete only
// within the same address family. No observed conflict is not evidence that a
// resource is free, reserved, supported, or safe to install. The result must
// not authorize execution; later adapters must check current state and lease
// preconditions through an appropriate controlled transaction.
func PreflightLinuxResource(input domain.LinuxResourcePreflightInput) (domain.LinuxResourcePreflight, error) {
	claim := input.Claim
	if !validLinuxID(claim.TenantID) || !validLinuxID(claim.LeaseID) || !validLinuxScope(claim.Scope) || !validLinuxValue(claim.Value, true) {
		return domain.LinuxResourcePreflight{}, fmt.Errorf("invalid resource claim")
	}
	if len(input.Leases) > MaxLinuxResourceEntries || len(input.Observed) > MaxLinuxResourceEntries {
		return domain.LinuxResourcePreflight{}, fmt.Errorf("resource snapshot exceeds entry limit")
	}
	var evidenceDiagnostics []domain.LinuxResourceDiagnostic
	if !input.Consistent {
		evidenceDiagnostics = append(evidenceDiagnostics, domain.LinuxResourceDiagnostic{Code: "snapshot-consistency-unknown"})
	}
	if !validLinuxEvidence(input.LeaseEvidence, claim.Scope) || !validLinuxEvidence(input.ObservationEvidence, claim.Scope) {
		evidenceDiagnostics = append(evidenceDiagnostics, domain.LinuxResourceDiagnostic{Code: "evidence-incomplete-or-unverified"})
	}
	if !input.LeaseEvidence.Fresh || !input.ObservationEvidence.Fresh {
		evidenceDiagnostics = append(evidenceDiagnostics, domain.LinuxResourceDiagnostic{Code: "evidence-stale-or-unknown"})
	}
	if len(evidenceDiagnostics) != 0 {
		return domain.LinuxResourcePreflight{Status: domain.LinuxResourceUnknown, Diagnostics: uniqueLinuxDiagnostics(evidenceDiagnostics)}, nil
	}
	seenLeases := make(map[linuxLeaseIdentity]bool, len(input.Leases))
	claimFound := false
	leaseMismatch := false
	var diagnostics []domain.LinuxResourceDiagnostic
	for _, lease := range input.Leases {
		if !validLinuxID(lease.TenantID) || !validLinuxID(lease.LeaseID) || lease.Scope != claim.Scope || !validLinuxValue(lease.Value, true) {
			return domain.LinuxResourcePreflight{}, fmt.Errorf("invalid scoped lease snapshot")
		}
		identity := linuxLeaseIdentity{tenant: lease.TenantID, lease: lease.LeaseID}
		if seenLeases[identity] {
			return domain.LinuxResourcePreflight{}, fmt.Errorf("duplicate scoped lease identity")
		}
		seenLeases[identity] = true
		if lease.TenantID == claim.TenantID && lease.LeaseID == claim.LeaseID {
			claimFound = true
			if lease.Value != claim.Value {
				leaseMismatch = true
				diagnostics = append(diagnostics, domain.LinuxResourceDiagnostic{Code: "lease-does-not-match-claim"})
			}
			continue
		}
		if linuxResourcesOverlap(claim.Value, lease.Value) {
			source := ""
			if lease.TenantID == claim.TenantID && lease.SourceVisible {
				source = lease.LeaseID
			}
			diagnostics = append(diagnostics, domain.LinuxResourceDiagnostic{Code: "competing-lease", SourceID: source})
		}
	}
	if !claimFound {
		diagnostics = append(diagnostics, domain.LinuxResourceDiagnostic{Code: "claim-lease-not-found"})
	}
	seenSources := make(map[string]bool, len(input.Observed))
	var matched []string
	unknown := !claimFound || leaseMismatch
	for _, observed := range input.Observed {
		if observed.Scope != claim.Scope || !validLinuxID(observed.SourceID) || !validLinuxValue(observed.Value, false) || seenSources[observed.SourceID] {
			return domain.LinuxResourcePreflight{}, fmt.Errorf("invalid scoped observation snapshot")
		}
		seenSources[observed.SourceID] = true
		switch observed.Owner {
		case domain.LinuxOwnerLease:
			if !validLinuxID(observed.TenantID) || !validLinuxID(observed.LeaseID) {
				return domain.LinuxResourcePreflight{}, fmt.Errorf("invalid observation owner")
			}
		case domain.LinuxOwnerThirdParty, domain.LinuxOwnerUnknown:
			if observed.TenantID != "" || observed.LeaseID != "" {
				return domain.LinuxResourcePreflight{}, fmt.Errorf("invalid observation owner")
			}
		default:
			return domain.LinuxResourcePreflight{}, fmt.Errorf("unknown observation owner")
		}
		if observed.Owner == domain.LinuxOwnerLease && observed.TenantID == claim.TenantID && observed.LeaseID == claim.LeaseID {
			if !claimFound || leaseMismatch {
				continue
			} else if !linuxValueWithinLease(observed.Value, claim.Value) {
				source := ""
				if observed.SourceVisible {
					source = observed.SourceID
				}
				diagnostics = append(diagnostics, domain.LinuxResourceDiagnostic{Code: "observation-exceeds-lease", SourceID: source})
			} else if observed.SourceVisible {
				matched = append(matched, observed.SourceID)
			}
			continue
		}
		if !linuxResourcesOverlap(claim.Value, observed.Value) {
			continue
		}
		switch observed.Owner {
		case domain.LinuxOwnerLease:
			source := ""
			if observed.TenantID == claim.TenantID && observed.SourceVisible {
				source = observed.SourceID
			}
			diagnostics = append(diagnostics, domain.LinuxResourceDiagnostic{Code: "competing-observation", SourceID: source})
		case domain.LinuxOwnerThirdParty:
			diagnostics = append(diagnostics, domain.LinuxResourceDiagnostic{Code: "competing-observation"})
		case domain.LinuxOwnerUnknown:
			unknown = true
			diagnostics = append(diagnostics, domain.LinuxResourceDiagnostic{Code: "observation-owner-unknown"})
		}
	}
	diagnostics = uniqueLinuxDiagnostics(diagnostics)
	sort.Strings(matched)
	status := domain.LinuxResourceNoObservedConflict
	for _, item := range diagnostics {
		if item.Code == "competing-lease" || item.Code == "competing-observation" || item.Code == "observation-exceeds-lease" {
			status = domain.LinuxResourceConflict
			break
		}
	}
	if status != domain.LinuxResourceConflict && unknown {
		status = domain.LinuxResourceUnknown
	}
	return domain.LinuxResourcePreflight{Status: status, Diagnostics: diagnostics, MatchedObservationSources: matched}, nil
}

type linuxLeaseIdentity struct{ tenant, lease string }

func validLinuxID(value string) bool {
	return len(value) <= 1024 && utf8.ValidString(value) && strings.TrimSpace(value) != ""
}

func validLinuxScope(scope domain.LinuxResourceScope) bool {
	return validLinuxID(scope.NodeID) && validLinuxID(scope.NetworkNamespaceID)
}

func validLinuxEvidence(evidence domain.LinuxResourceEvidence, scope domain.LinuxResourceScope) bool {
	return evidence.Scope == scope && evidence.Verified && evidence.Complete && validLinuxID(evidence.SourceID) && validLinuxID(evidence.Version) && validPathDigest(evidence.Digest)
}

func validLinuxValue(value domain.LinuxResourceValue, lease bool) bool {
	switch value.Kind {
	case domain.LinuxMarkMask:
		return value.Mask != 0 && value.Number == 0 && (value.Family == domain.LinuxAllFamilies || !lease && (value.Family == domain.LinuxIPv4 || value.Family == domain.LinuxIPv6))
	case domain.LinuxRouteTable:
		return value.Mask == 0 && value.Number != 0 && (value.Family == domain.LinuxIPv4 || value.Family == domain.LinuxIPv6)
	case domain.LinuxRulePriority:
		return value.Mask == 0 && (value.Family == domain.LinuxIPv4 || value.Family == domain.LinuxIPv6)
	default:
		return false
	}
}

func linuxResourcesOverlap(a, b domain.LinuxResourceValue) bool {
	if a.Kind != b.Kind {
		return false
	}
	if a.Kind == domain.LinuxMarkMask {
		return a.Mask&b.Mask != 0
	}
	return a.Family == b.Family && a.Number == b.Number
}

func linuxValueWithinLease(observed, lease domain.LinuxResourceValue) bool {
	if observed.Kind != lease.Kind {
		return false
	}
	if lease.Kind == domain.LinuxMarkMask {
		return observed.Mask & ^lease.Mask == 0
	}
	return observed.Family == lease.Family && observed.Number == lease.Number
}

func uniqueLinuxDiagnostics(items []domain.LinuxResourceDiagnostic) []domain.LinuxResourceDiagnostic {
	sort.Slice(items, func(i, j int) bool {
		if items[i].Code != items[j].Code {
			return items[i].Code < items[j].Code
		}
		return items[i].SourceID < items[j].SourceID
	})
	result := items[:0]
	for _, item := range items {
		if len(result) == 0 || result[len(result)-1] != item {
			result = append(result, item)
		}
	}
	return result
}
