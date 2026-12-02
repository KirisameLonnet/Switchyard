package domain

import (
	"slices"
	"time"
)

type DNSDomainGroupSourceRef struct {
	SourceID   string `json:"sourceId"`
	Generation uint64 `json:"generation,string"`
	Digest     string `json:"sha256"`
}

type DNSDomainGroupSave struct {
	Scope            DNSRuleSourceScope        `json:"scope"`
	OperationID      string                    `json:"operationId"`
	GroupID          string                    `json:"groupId,omitempty"`
	ExpectedRevision uint64                    `json:"expectedRevision,string"`
	Name             string                    `json:"name"`
	Include          []DNSDomainPattern        `json:"include,omitempty"`
	Exclude          []DNSDomainPattern        `json:"exclude,omitempty"`
	Sources          []DNSDomainGroupSourceRef `json:"sources,omitempty"`
}

func (s DNSDomainGroupSave) RequestDigest(actor string) string {
	s.Sources = slices.Clone(s.Sources)
	slices.SortFunc(s.Sources, func(a, b DNSDomainGroupSourceRef) int {
		if a.SourceID < b.SourceID {
			return -1
		}
		if a.SourceID > b.SourceID {
			return 1
		}
		return 0
	})
	return policyPackageHash(struct {
		Operation string             `json:"operation"`
		Actor     string             `json:"actor"`
		Save      DNSDomainGroupSave `json:"save"`
	}{"dns-domain-group.v1", actor, s})
}

func (s DNSDomainGroupSave) AssignedGroupID(actor string) string {
	if s.GroupID != "" {
		return s.GroupID
	}
	return "domain-group-" + policyPackageHash([5]string{"dns-domain-group.v1", s.Scope.TenantID, s.Scope.LibraryID, actor, s.OperationID})
}

type DNSDomainGroupSummary struct {
	Reference DNSGroupVersion `json:"reference"`
	Name      string          `json:"name"`
	Included  int             `json:"included"`
	Excluded  int             `json:"excluded"`
}

type DNSDomainGroupRecord struct {
	Name          string                    `json:"name"`
	Group         DNSDomainGroup            `json:"group"`
	ManualInclude []DNSDomainPattern        `json:"manualInclude,omitempty"`
	ManualExclude []DNSDomainPattern        `json:"manualExclude,omitempty"`
	Sources       []DNSDomainGroupSourceRef `json:"sources,omitempty"`
	SavedAt       time.Time                 `json:"savedAt"`
	SavedBy       string                    `json:"savedBy"`
}

func (r DNSDomainGroupRecord) Summary() DNSDomainGroupSummary {
	return DNSDomainGroupSummary{Reference: r.Group.Version, Name: r.Name, Included: len(r.Group.Include), Excluded: len(r.Group.Exclude)}
}
