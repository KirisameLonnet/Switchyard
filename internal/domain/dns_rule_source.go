package domain

import "time"

type DNSRuleSourceScope struct {
	TenantID  string `json:"tenantId"`
	LibraryID string `json:"libraryId"`
}

func (s DNSRuleSourceScope) ResourceID() string {
	return ObjectLibraryResourceID(s.TenantID, s.LibraryID)
}

type DNSRuleSourceEntry struct {
	DNSDomainSource
	HTTPSHost         string `json:"httpsHost,omitempty"`
	SignatureVerified bool   `json:"signatureVerified,omitempty"`
}

type DNSRuleSourceSnapshot struct {
	Scope        DNSRuleSourceScope   `json:"scope"`
	Generation   uint64               `json:"generation,string"`
	Sources      []DNSRuleSourceEntry `json:"sources"`
	SavedAt      time.Time            `json:"savedAt"`
	SavedBy      string               `json:"savedBy"`
	PreviewToken string               `json:"previewToken"`
}

type DNSRuleSourcePending struct {
	Scope              DNSRuleSourceScope     `json:"scope"`
	BaseGeneration     uint64                 `json:"baseGeneration,string"`
	Actor              string                 `json:"actor"`
	AuthorizationFence AuthFencePreconditions `json:"authorizationFence"`
	Token              string                 `json:"token"`
	ExpiresAt          time.Time              `json:"expiresAt"`
	Entry              DNSRuleSourceEntry     `json:"entry"`
}

type DNSRuleSourceChange struct {
	DNSDomainPattern
	Excluded bool
}

type DNSRuleSourceDifference struct {
	Before          *DNSRuleSourceEntry
	Added, Removed  int
	AddedExamples   []DNSRuleSourceChange
	RemovedExamples []DNSRuleSourceChange
}
