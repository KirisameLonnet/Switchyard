package compiler

import (
	"cmp"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"switchyard/internal/domain"
)

const DNSRuleSourcePreviewLifetime = 10 * time.Minute
const DNSRuleSourceStorageLimit = 256 << 10

var ErrDNSRuleSourceInvalid = errors.New("invalid DNS rule source snapshot or input")

func ValidDNSRuleSourceScope(scope domain.DNSRuleSourceScope) bool {
	return validPlanID(scope.TenantID) && validPlanID(scope.LibraryID)
}

func ValidDNSRuleSourcePending(pending domain.DNSRuleSourcePending) bool {
	fence := pending.AuthorizationFence
	return ValidDNSRuleSourceScope(pending.Scope) && validPlanID(pending.Actor) && ValidDNSRuleSourceToken(pending.Token) &&
		fence.TenantID == pending.Scope.TenantID && fence.AuthorityEpoch != "" && fence.FenceRevision != 0 && fence.EpochRevision != 0 &&
		!pending.ExpiresAt.IsZero() && validDNSRuleSourceEntry(pending.Scope, pending.Entry)
}

func ValidDNSRuleSourceToken(token string) bool { return validPathDigest(token) }

func ValidDNSRuleSourceSnapshot(snapshot domain.DNSRuleSourceSnapshot) bool {
	if !ValidDNSRuleSourceScope(snapshot.Scope) || snapshot.Generation == 0 || !validPlanID(snapshot.SavedBy) || snapshot.SavedAt.IsZero() ||
		!ValidDNSRuleSourceToken(snapshot.PreviewToken) || len(snapshot.Sources) == 0 || len(snapshot.Sources) > MaxIPRuleSources {
		return false
	}
	for i, source := range snapshot.Sources {
		if !validDNSRuleSourceEntry(snapshot.Scope, source) || i > 0 && snapshot.Sources[i-1].Pin.SourceID >= source.Pin.SourceID {
			return false
		}
	}
	return true
}

func validDNSRuleSourceEntry(scope domain.DNSRuleSourceScope, entry domain.DNSRuleSourceEntry) bool {
	if entry.TenantID != scope.TenantID || !validDNSDomainSourcePin(entry.Pin) || len(entry.Include) == 0 ||
		len(entry.Include) > MaxDNSPatternsPerGroup || len(entry.Exclude) > MaxDNSPatternsPerGroup-len(entry.Include) {
		return false
	}
	if entry.HTTPSHost != "" {
		host, err := NormalizeDNSName(entry.HTTPSHost)
		if err != nil || host != entry.HTTPSHost {
			return false
		}
	}
	for _, list := range [][]domain.DNSDomainPattern{entry.Include, entry.Exclude} {
		normal, err := normalizeDNSPatterns(list)
		if err != nil || !slices.Equal(list, normal) {
			return false
		}
	}
	return true
}

// AdvanceDNSRuleSources publishes exactly one normalized source into a new
// independent library snapshot. It is also used to check preview capacity.
func AdvanceDNSRuleSources(current domain.DNSRuleSourceSnapshot, pending domain.DNSRuleSourcePending, now time.Time) (domain.DNSRuleSourceSnapshot, error) {
	if !ValidDNSRuleSourcePending(pending) || current.Scope != pending.Scope || current.Generation != pending.BaseGeneration ||
		current.Generation+1 == 0 || !now.Before(pending.ExpiresAt) {
		return domain.DNSRuleSourceSnapshot{}, ErrDNSRuleSourceInvalid
	}
	next := domain.DNSRuleSourceSnapshot{Scope: current.Scope, Generation: current.Generation + 1, Sources: slices.Clone(current.Sources),
		SavedAt: now.UTC(), SavedBy: pending.Actor, PreviewToken: pending.Token}
	index, found := slices.BinarySearchFunc(next.Sources, pending.Entry.Pin.SourceID, compareDNSRuleSourceID)
	if found {
		next.Sources[index] = pending.Entry
	} else {
		next.Sources = slices.Insert(next.Sources, index, pending.Entry)
	}
	if !ValidDNSRuleSourceSnapshot(next) {
		return domain.DNSRuleSourceSnapshot{}, ErrDNSRuleSourceInvalid
	}
	encoded, err := json.Marshal(next)
	if err != nil || len(encoded) > DNSRuleSourceStorageLimit {
		return domain.DNSRuleSourceSnapshot{}, ErrDNSRuleSourceInvalid
	}
	return next, nil
}

func DiffDNSRuleSource(snapshot domain.DNSRuleSourceSnapshot, after domain.DNSRuleSourceEntry) domain.DNSRuleSourceDifference {
	var diff domain.DNSRuleSourceDifference
	var before domain.DNSRuleSourceEntry
	if index, found := slices.BinarySearchFunc(snapshot.Sources, after.Pin.SourceID, compareDNSRuleSourceID); found {
		before = snapshot.Sources[index]
		diff.Before = &before
	}
	const maxExamples = 64
	for _, change := range []struct {
		old, new []domain.DNSDomainPattern
		excluded bool
	}{{before.Include, after.Include, false}, {before.Exclude, after.Exclude, true}} {
		old := dnsPatternIndex(change.old)
		new := dnsPatternIndex(change.new)
		for _, pattern := range change.new {
			if _, exists := old[pattern]; !exists {
				diff.Added++
				if len(diff.AddedExamples) < maxExamples {
					diff.AddedExamples = append(diff.AddedExamples, domain.DNSRuleSourceChange{DNSDomainPattern: pattern, Excluded: change.excluded})
				}
			}
		}
		for _, pattern := range change.old {
			if _, exists := new[pattern]; !exists {
				diff.Removed++
				if len(diff.RemovedExamples) < maxExamples {
					diff.RemovedExamples = append(diff.RemovedExamples, domain.DNSRuleSourceChange{DNSDomainPattern: pattern, Excluded: change.excluded})
				}
			}
		}
	}
	return diff
}

func compareDNSRuleSourceID(entry domain.DNSRuleSourceEntry, id string) int {
	return cmp.Compare(entry.Pin.SourceID, id)
}
