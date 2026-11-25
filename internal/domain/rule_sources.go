package domain

import "net/netip"

// IPRuleSourceVersion binds a normalized IP set to a tenant, its intent
// address group, and one verified version of the upstream bytes.
type IPRuleSourceVersion struct {
	SourceID        string         `json:"sourceId"`
	GroupID         string         `json:"groupId"`
	Format          string         `json:"format"`
	UpstreamVersion string         `json:"upstreamVersion"`
	UpstreamDigest  string         `json:"upstreamSha256"`
	ImportedAt      string         `json:"importedAt"`
	Signer          string         `json:"signer,omitempty"`
	Signature       string         `json:"signature,omitempty"`
	Prefixes        []netip.Prefix `json:"prefixes"`
}

type IPRuleSourceSnapshot struct {
	SchemaVersion string                `json:"schemaVersion"`
	TenantID      string                `json:"tenantId"`
	Sources       []IPRuleSourceVersion `json:"sources"`
}
