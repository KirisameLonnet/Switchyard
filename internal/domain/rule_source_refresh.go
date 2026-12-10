package domain

import (
	"errors"
	"net/netip"
	"strings"
	"time"
)

// RuleSourceRefreshSchema names the operational record which stages a fetched
// IP rule-source version for confirmation. The immutable versions themselves
// stay in the object-library source generations; this record only tracks the
// last attempt and an unpublished candidate.
const RuleSourceRefreshSchema = "switchyard.rule-source-refresh.v1"

// RuleSourceRefreshDefaultDropPercent is the registered prefix-count drop
// threshold. A fetch losing more than this share of the previous prefixes is
// rejected and the previous version is retained.
const RuleSourceRefreshDefaultDropPercent = 50

var ErrRuleSourceRefreshConflict = errors.New("rule source refresh record or source generation changed")

const (
	RuleSourceRefreshAuto   = "auto"
	RuleSourceRefreshManual = "manual"
)

const (
	RuleSourceRefreshPublished = "published"
	RuleSourceRefreshPending   = "pending"
	RuleSourceRefreshUnchanged = "unchanged"
	RuleSourceRefreshRejected  = "rejected"
	RuleSourceRefreshSkipped   = "skipped"
	RuleSourceRefreshBusy      = "busy"
)

// Fault codes carried by a rejected attempt. They stay bounded identifiers so
// they can label metrics and operator output without echoing remote content.
const (
	RuleSourceFaultEmpty        = "empty-download"
	RuleSourceFaultFormat       = "format"
	RuleSourceFaultNetwork      = "network"
	RuleSourceFaultOrigin       = "origin"
	RuleSourceFaultOversized    = "oversized"
	RuleSourceFaultSharpDrop    = "sharp-drop"
	RuleSourceFaultUnregistered = "unregistered-source"
	RuleSourceFaultSigned       = "signed-source"
	RuleSourceFaultConflict     = "conflict"
	RuleSourceFaultPropagation  = "propagation"
)

type RuleSourceRefreshScope struct {
	TenantID  string `json:"tenantId"`
	LibraryID string `json:"libraryId"`
	SourceID  string `json:"sourceId"`
}

func (s RuleSourceRefreshScope) Valid() bool {
	return inventoryID(s.TenantID) && inventoryID(s.LibraryID) && inventoryID(s.SourceID)
}

// RuleSourceRefreshDiff counts prefixes present only after or only before a
// change. A same-size but fully replaced list therefore has both counts.
type RuleSourceRefreshDiff struct {
	Added   int `json:"added"`
	Removed int `json:"removed"`
}

// ComputeRuleSourceDiff compares two normalized prefix sets. Inputs are the
// verified, sorted sets stored in an IP rule-source version.
func ComputeRuleSourceDiff(before, after []netip.Prefix) RuleSourceRefreshDiff {
	out := RuleSourceRefreshDiff{}
	remaining := make(map[netip.Prefix]bool, len(before))
	for _, prefix := range before {
		remaining[prefix.Masked()] = true
	}
	for _, prefix := range after {
		masked := prefix.Masked()
		if remaining[masked] {
			delete(remaining, masked)
		} else {
			out.Added++
		}
	}
	out.Removed = len(remaining)
	return out
}

// RuleSourceRefreshAttempt is the latest fetch observation for one source.
// URL keeps only the origin and path; query strings can carry credentials and
// are never persisted.
type RuleSourceRefreshAttempt struct {
	At         string `json:"at"`
	Outcome    string `json:"outcome"`
	Fault      string `json:"fault,omitempty"`
	SourceURL  string `json:"sourceUrl,omitempty"`
	Sha256     string `json:"sha256,omitempty"`
	Prefixes   int    `json:"prefixes,omitempty"`
	Generation uint64 `json:"generation,omitempty"`
	// Diff is present whenever a fetched version was compared with the
	// retained one, including immediately published automatic updates.
	Diff *RuleSourceRefreshDiff `json:"diff,omitempty"`
}

// RuleSourceRefreshCandidate is a verified, unpublished fetched version shown
// for manual confirmation.
type RuleSourceRefreshCandidate struct {
	Source   IPRuleSourceVersion   `json:"source"`
	Diff     RuleSourceRefreshDiff `json:"diff"`
	StagedAt string                `json:"stagedAt"`
}

// RuleSourceRefreshRecord is operational state per tenant, library and source.
// It is not intent authority: publishing advances the object-library source
// generation, and the record is repaired from it.
type RuleSourceRefreshRecord struct {
	SchemaVersion string                      `json:"schemaVersion"`
	Scope         RuleSourceRefreshScope      `json:"scope"`
	LastAttempt   *RuleSourceRefreshAttempt   `json:"lastAttempt,omitempty"`
	Candidate     *RuleSourceRefreshCandidate `json:"candidate,omitempty"`
	// Propagation records the library and policy revisions the last successful
	// refresh published, so an operator can audit and roll back by revision.
	Propagation *RuleSourcePropagation `json:"propagation,omitempty"`
}

// RuleSourcePropagation is the data-plane result of one refresh.
type RuleSourcePropagation struct {
	LibraryRevision uint64                        `json:"libraryRevision,omitempty"`
	LibraryWorkID   string                        `json:"libraryWorkId,omitempty"`
	Policies        []RuleSourcePolicyPropagation `json:"policies,omitempty"`
}

type RuleSourcePolicyPropagation struct {
	ResourceID string `json:"resourceId"`
	Revision   uint64 `json:"revision"`
	WorkID     string `json:"workId,omitempty"`
}

// Valid verifies a record read back from storage. It deliberately checks the
// same invariants the refresh service maintains while staging.
func (r RuleSourceRefreshRecord) Valid() bool {
	if r.SchemaVersion != RuleSourceRefreshSchema || !r.Scope.Valid() {
		return false
	}
	if attempt := r.LastAttempt; attempt != nil {
		if !validRefreshTime(attempt.At) || !validRefreshOutcome(attempt.Outcome) || !validRefreshFault(attempt.Fault) ||
			attempt.Prefixes < 0 || attempt.Sha256 != "" && !inventoryDigest(attempt.Sha256) ||
			attempt.SourceURL != "" && (len(attempt.SourceURL) > 2048 || !strings.HasPrefix(attempt.SourceURL, "https://")) ||
			attempt.Diff != nil && (attempt.Diff.Added < 0 || attempt.Diff.Removed < 0) {
			return false
		}
	}
	if candidate := r.Candidate; candidate != nil {
		if !validRefreshTime(candidate.StagedAt) || candidate.Diff.Added < 0 || candidate.Diff.Removed < 0 ||
			!validRefreshSource(r.Scope, candidate.Source) {
			return false
		}
	}
	return true
}

func validRefreshSource(scope RuleSourceRefreshScope, source IPRuleSourceVersion) bool {
	if source.SourceID != scope.SourceID || !inventoryID(source.GroupID) || len(source.Format) == 0 || len(source.Format) > 64 ||
		!inventoryID(source.UpstreamVersion) || !inventoryDigest(source.UpstreamDigest) || !validRefreshTime(source.ImportedAt) ||
		len(source.Prefixes) == 0 {
		return false
	}
	for i, prefix := range source.Prefixes {
		if !prefix.IsValid() || prefix != prefix.Masked() || prefix.Addr().Is4In6() || prefix.Addr().Zone() != "" ||
			i > 0 && source.Prefixes[i-1].Compare(prefix) >= 0 {
			return false
		}
	}
	return true
}

func validRefreshTime(value string) bool {
	parsed, err := time.Parse(time.RFC3339, value)
	return err == nil && parsed.UTC().Format(time.RFC3339) == value
}

func validRefreshOutcome(value string) bool {
	switch value {
	case RuleSourceRefreshPublished, RuleSourceRefreshPending, RuleSourceRefreshUnchanged,
		RuleSourceRefreshRejected, RuleSourceRefreshSkipped, RuleSourceRefreshBusy:
		return true
	}
	return false
}

func validRefreshFault(value string) bool {
	if value == "" {
		return true
	}
	if len(value) > 64 || value[0] == '-' || value[len(value)-1] == '-' {
		return false
	}
	for _, c := range value {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}
