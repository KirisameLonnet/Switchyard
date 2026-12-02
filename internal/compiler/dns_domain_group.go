package compiler

import (
	"cmp"
	"errors"
	"slices"
	"time"

	"switchyard/internal/domain"
)

const MaxDNSDomainGroups = 128
const DNSDomainGroupStorageLimit = 256 << 10

var ErrDNSDomainGroupInvalid = errors.New("invalid DNS domain group or exact source reference")

func ValidDNSDomainGroupID(id string) bool                         { return validPlanID(id) }
func ValidDNSDomainGroupReference(ref domain.DNSGroupVersion) bool { return validDNSGroupVersion(ref) }

func CanonicalDNSDomainGroupSave(s domain.DNSDomainGroupSave) (domain.DNSDomainGroupSave, error) {
	var empty domain.DNSDomainGroupSave
	if !ValidDNSRuleSourceScope(s.Scope) || !validPlanID(s.OperationID) || !validPlanID(s.Name) ||
		(s.GroupID == "") != (s.ExpectedRevision == 0) || s.GroupID != "" && !validPlanID(s.GroupID) || s.ExpectedRevision+1 == 0 ||
		len(s.Include) > MaxDNSPatternsPerGroup || len(s.Exclude) > MaxDNSPatternsPerGroup-len(s.Include) ||
		len(s.Sources) > MaxIPRuleSources || len(s.Include) == 0 && len(s.Sources) == 0 {
		return empty, ErrDNSDomainGroupInvalid
	}
	var err error
	s.Include, err = normalizeDNSPatterns(s.Include)
	if err != nil {
		return empty, ErrDNSDomainGroupInvalid
	}
	s.Exclude, err = normalizeDNSPatterns(s.Exclude)
	if err != nil {
		return empty, ErrDNSDomainGroupInvalid
	}
	s.Sources = slices.Clone(s.Sources)
	slices.SortFunc(s.Sources, func(a, b domain.DNSDomainGroupSourceRef) int { return cmp.Compare(a.SourceID, b.SourceID) })
	for idx, source := range s.Sources {
		if !validPlanID(source.SourceID) || source.Generation == 0 || !validPathDigest(source.Digest) || idx > 0 && s.Sources[idx-1].SourceID == source.SourceID {
			return empty, ErrDNSDomainGroupInvalid
		}
	}
	return s, nil
}

func BuildDNSDomainGroupRecord(s domain.DNSDomainGroupSave, sources []domain.DNSRuleSourceEntry, actor string, at time.Time) (domain.DNSDomainGroupRecord, error) {
	var empty domain.DNSDomainGroupRecord
	s, err := CanonicalDNSDomainGroupSave(s)
	if err != nil || len(sources) != len(s.Sources) || !validPlanID(actor) || at.IsZero() {
		return empty, ErrDNSDomainGroupInvalid
	}
	group := domain.DNSDomainGroup{Version: domain.DNSGroupVersion{TenantID: s.Scope.TenantID, LibraryID: s.Scope.LibraryID,
		GroupID: s.AssignedGroupID(actor), Revision: s.ExpectedRevision + 1}, Include: slices.Clone(s.Include), Exclude: slices.Clone(s.Exclude)}
	for i, source := range sources {
		ref := s.Sources[i]
		if source.Pin.SourceID != ref.SourceID || source.Pin.UpstreamDigest != ref.Digest || !validDNSRuleSourceEntry(s.Scope, source) {
			return empty, ErrDNSDomainGroupInvalid
		}
		if len(source.Include)+len(source.Exclude)+len(group.Include)+len(group.Exclude) > 2*MaxDNSPatternsPerGroup {
			return empty, ErrDNSDomainGroupInvalid
		}
		group.Sources = append(group.Sources, source.Pin)
		group.Include, _ = normalizeDNSPatterns(append(group.Include, source.Include...))
		group.Exclude, _ = normalizeDNSPatterns(append(group.Exclude, source.Exclude...))
	}
	matcher, err := NewDNSDomainMatcher(group)
	if err != nil {
		return empty, ErrDNSDomainGroupInvalid
	}
	return domain.DNSDomainGroupRecord{Name: s.Name, Group: matcher.Group(), ManualInclude: s.Include,
		ManualExclude: s.Exclude, Sources: s.Sources, SavedBy: actor, SavedAt: at.UTC()}, nil
}

func ValidDNSDomainGroupSummary(s domain.DNSDomainGroupSummary) bool {
	return validDNSGroupVersion(s.Reference) && validPlanID(s.Name) && s.Included > 0 && s.Included <= MaxDNSPatternsPerGroup &&
		s.Excluded >= 0 && s.Excluded <= MaxDNSPatternsPerGroup-s.Included
}

func ValidDNSDomainGroupRecord(r domain.DNSDomainGroupRecord) bool {
	matcher, err := NewDNSDomainMatcher(r.Group)
	group := r.Group
	if err != nil || !ValidDNSDomainGroupSummary(r.Summary()) || !validPlanID(r.SavedBy) || r.SavedAt.IsZero() ||
		len(r.Sources) != len(group.Sources) || len(r.ManualInclude)+len(r.ManualExclude) > MaxDNSPatternsPerGroup {
		return false
	}
	canonical := matcher.Group()
	if !slices.Equal(canonical.Include, group.Include) || !slices.Equal(canonical.Exclude, group.Exclude) || !slices.Equal(canonical.Sources, group.Sources) {
		return false
	}
	for i, src := range r.Sources {
		if src.SourceID != group.Sources[i].SourceID || src.Digest != group.Sources[i].UpstreamDigest || src.Generation == 0 {
			return false
		}
	}
	for _, patterns := range []struct{ manual, all []domain.DNSDomainPattern }{{r.ManualInclude, group.Include}, {r.ManualExclude, group.Exclude}} {
		manual, err := normalizeDNSPatterns(patterns.manual)
		if err != nil || !slices.Equal(manual, patterns.manual) {
			return false
		}
		set := dnsPatternIndex(patterns.all)
		for _, value := range manual {
			if _, included := set[value]; !included {
				return false
			}
		}
	}
	return true
}
