package domain

import (
	"net/netip"
	"time"
)

type DNSDomainMatchKind string

const (
	DNSExactName DNSDomainMatchKind = "exact"
	DNSSuffix    DNSDomainMatchKind = "suffix"
)

type DNSDomainPattern struct {
	Kind DNSDomainMatchKind `json:"kind"`
	Name string             `json:"name"`
}

// DNSGroupVersion pins a named group in an immutable object-library version.
type DNSGroupVersion struct {
	TenantID  string `json:"tenantId"`
	LibraryID string `json:"libraryId"`
	GroupID   string `json:"groupId"`
	Revision  uint64 `json:"revision,string"`
	Digest    string `json:"sha256"`
}

type DNSDomainGroup struct {
	Version DNSGroupVersion      `json:"version"`
	Include []DNSDomainPattern   `json:"include"`
	Exclude []DNSDomainPattern   `json:"exclude"`
	Sources []DNSDomainSourcePin `json:"sources,omitempty"`
}

type DNSDomainSourcePin struct {
	SourceID        string `json:"sourceId"`
	Format          string `json:"format"`
	UpstreamVersion string `json:"upstreamVersion"`
	UpstreamDigest  string `json:"upstreamSha256"`
}

// DNSDomainSource is the normalized result of importing one complete feed.
// Persist it by its version and integrity pin before adding it to a group.
type DNSDomainSource struct {
	TenantID string             `json:"tenantId"`
	Pin      DNSDomainSourcePin `json:"pin"`
	Include  []DNSDomainPattern `json:"include"`
	Exclude  []DNSDomainPattern `json:"exclude"`
}

type DNSResolverScope struct {
	Node           NodeRecoveryScope `json:"node"`
	IngressPointID string            `json:"ingressPointId"`
	ResolverID     string            `json:"resolverId"`
	// Generation changes when the resolver is rebound or its event stream
	// restarts. Old observations cannot populate new sets.
	Generation uint64 `json:"generation,string"`
}

type DNSAddressSetKey struct {
	Resolver DNSResolverScope  `json:"resolver"`
	Group    DNSGroupVersion   `json:"group"`
	Family   PathAddressFamily `json:"family"`
}

type DNSExpiryMode string

const (
	DNSExpiryTTL   DNSExpiryMode = "ttl"
	DNSExpiryFixed DNSExpiryMode = "fixed"
	DNSExpiryIdle  DNSExpiryMode = "idle"
)

type DNSAddressMember struct {
	Address netip.Addr `json:"address"`
	// Query is known for answer-derived memberships. Native lookup tables
	// often contain addresses only.
	Query     string    `json:"query,omitempty"`
	ExpiresAt time.Time `json:"expiresAt,omitzero"`
}

// DNSAddressSet is a complete runtime observation, not an intent revision.
// A zero member expiry is allowed only for native snapshots that do not
// report per-entry expiry. FreshUntil still bounds use of the evidence.
type DNSAddressSet struct {
	Key        DNSAddressSetKey   `json:"key"`
	Expiry     DNSExpiryMode      `json:"expiry"`
	Sequence   uint64             `json:"sequence,string"`
	Snapshot   PathSnapshotRef    `json:"snapshot"`
	ObservedAt time.Time          `json:"observedAt"`
	FreshUntil time.Time          `json:"freshUntil"`
	Complete   bool               `json:"complete"`
	Members    []DNSAddressMember `json:"members"`
}

type DNSAliasRecord struct {
	Owner      string `json:"owner"`
	Target     string `json:"target"`
	TTLSeconds uint32 `json:"ttlSeconds"`
}

type DNSAddressRecord struct {
	Owner      string     `json:"owner"`
	Address    netip.Addr `json:"address"`
	TTLSeconds uint32     `json:"ttlSeconds"`
}

type DNSAnswerStatus string

const (
	DNSAnswer    DNSAnswerStatus = "answer"
	DNSNoData    DNSAnswerStatus = "no-data"
	DNSNameError DNSAnswerStatus = "name-error"
)

// DNSAnswerObservation describes an authenticated resolver answer. Family in
// Key identifies the question type (A or AAAA). Producers exclude authority
// and additional records and set Complete only for a non-truncated answer.
type DNSAnswerObservation struct {
	Key        DNSAddressSetKey   `json:"key"`
	Question   string             `json:"question"`
	Status     DNSAnswerStatus    `json:"status"`
	Sequence   uint64             `json:"sequence,string"`
	Snapshot   PathSnapshotRef    `json:"snapshot"`
	ObservedAt time.Time          `json:"observedAt"`
	FreshUntil time.Time          `json:"freshUntil"`
	Complete   bool               `json:"complete"`
	Aliases    []DNSAliasRecord   `json:"aliases"`
	Addresses  []DNSAddressRecord `json:"addresses"`
}

// DNSRuleCondition adds a destination group predicate to an ordinary rule.
// It is ANDed with the rule's existing fields and ORed across its groups.
type DNSRuleCondition struct {
	RuleID string            `json:"ruleId"`
	Groups []DNSGroupVersion `json:"groups"`
}

type DNSPolicyView struct {
	Resolver DNSResolverScope `json:"resolver"`
	At       time.Time        `json:"at"`
	Sets     []DNSAddressSet  `json:"sets"`
}

// DNSGroupMatch is evidence about destination-IP membership only. Queries
// learned from the resolver cannot identify a later connection's hostname.
type DNSGroupMatch struct {
	Group   DNSGroupVersion    `json:"group"`
	Expiry  DNSExpiryMode      `json:"expiry"`
	Members []DNSAddressMember `json:"members"`
}

type DNSPolicyDecision struct {
	Decision
	Groups []DNSGroupMatch `json:"dnsMatches,omitempty"`
}
