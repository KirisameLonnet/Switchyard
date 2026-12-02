package compiler

import (
	"cmp"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"time"

	"switchyard/internal/domain"
)

const (
	MaxDNSSetMembers    = 65536
	maxDNSAliasHops     = 16
	maxDNSAnswerRecords = 512
)

var ErrDNSObservationChanged = errors.New("DNS observation is stale or belongs to another generation")

// ApplyDNSAnswer updates a TTL-driven set from an authenticated complete
// answer. Retain older positive evidence until its original expiry so a
// client's still-valid cached address continues to be covered. Observations
// are contiguous within a key, including over resolver restarts (new keys).
func ApplyDNSAnswer(matcher *DNSDomainMatcher, prior *domain.DNSAddressSet, answer domain.DNSAnswerObservation) (domain.DNSAddressSet, error) {
	var empty domain.DNSAddressSet
	set := domain.DNSAddressSet{Key: answer.Key, Expiry: domain.DNSExpiryTTL, Sequence: answer.Sequence,
		Snapshot: answer.Snapshot, ObservedAt: answer.ObservedAt, FreshUntil: answer.FreshUntil, Complete: answer.Complete}
	if matcher == nil || matcher.group.Version != set.Key.Group || !validDNSSetHeader(set) ||
		len(answer.Aliases) > maxDNSAnswerRecords || len(answer.Addresses) > maxDNSAnswerRecords-len(answer.Aliases) {
		return empty, fmt.Errorf("invalid DNS answer identity, evidence or size")
	}
	if prior == nil && set.Sequence != 1 || prior != nil && set.Sequence != prior.Sequence && (prior.Sequence == math.MaxUint64 || set.Sequence != prior.Sequence+1) {
		return empty, ErrDNSObservationChanged
	}
	replay, err := advanceDNSSet(prior, set)
	if err != nil {
		return empty, err
	}
	if replay {
		set.Members = slices.Clone(prior.Members)
		return set, nil
	}
	query, err := NormalizeDNSName(answer.Question)
	if err != nil {
		return empty, err
	}
	observed, err := dnsAnswerMembers(query, answer)
	if err != nil {
		return empty, err
	}
	if !matcher.matchesCanonical(query) {
		observed = nil
	}
	if prior != nil {
		for _, member := range prior.Members {
			if set.ObservedAt.Before(member.ExpiresAt) {
				observed = append(observed, member)
			}
		}
	}
	slices.SortFunc(observed, func(a, b domain.DNSAddressMember) int {
		return cmp.Or(compareDNSMembers(a, b), b.ExpiresAt.Compare(a.ExpiresAt))
	})
	set.Members = slices.CompactFunc(observed, func(a, b domain.DNSAddressMember) bool { return compareDNSMembers(a, b) == 0 })
	if len(set.Members) > MaxDNSSetMembers {
		return empty, fmt.Errorf("DNS address set exceeds member limit")
	}
	return set, nil
}

// AcceptNativeDNSAddressSet replaces a complete native snapshot for the
// expected binding. Incomplete snapshots never replace valid observations.
// Fixed and idle expiry are reported exactly as observed by the adapter.
func AcceptNativeDNSAddressSet(expected domain.DNSAddressSetKey, prior *domain.DNSAddressSet, incoming domain.DNSAddressSet) (domain.DNSAddressSet, error) {
	var empty domain.DNSAddressSet
	if incoming.Key != expected || (incoming.Expiry != domain.DNSExpiryFixed && incoming.Expiry != domain.DNSExpiryIdle) ||
		!validDNSSetHeader(incoming) || len(incoming.Members) > MaxDNSSetMembers {
		return empty, fmt.Errorf("invalid or incomplete native DNS address set")
	}
	incoming.Members = slices.Clone(incoming.Members)
	slices.SortFunc(incoming.Members, compareDNSMembers)
	if !validDNSMembers(incoming) {
		return empty, fmt.Errorf("invalid native DNS address membership or expiry")
	}
	replay, err := advanceDNSSet(prior, incoming)
	if err != nil {
		return empty, err
	}
	if replay && !slices.EqualFunc(incoming.Members, prior.Members, func(a, b domain.DNSAddressMember) bool {
		return compareDNSMembers(a, b) == 0 && a.ExpiresAt.Equal(b.ExpiresAt)
	}) {
		return empty, ErrDNSObservationChanged
	}
	return incoming, nil
}

func advanceDNSSet(prior *domain.DNSAddressSet, next domain.DNSAddressSet) (replay bool, err error) {
	if prior == nil {
		return false, nil
	}
	if prior.Key != next.Key || prior.Expiry != next.Expiry || !validDNSSetHeader(*prior) || !validDNSMembers(*prior) ||
		next.Sequence < prior.Sequence || next.ObservedAt.Before(prior.ObservedAt) {
		return false, ErrDNSObservationChanged
	}
	if next.Sequence == prior.Sequence {
		if next.Snapshot != prior.Snapshot || !next.ObservedAt.Equal(prior.ObservedAt) || !next.FreshUntil.Equal(prior.FreshUntil) {
			return false, ErrDNSObservationChanged
		}
		return true, nil
	}
	return false, nil
}

func validDNSResolver(resolver domain.DNSResolverScope) bool {
	return validPlanID(resolver.Node.TenantID) && validPlanID(resolver.Node.NodeID) && validPlanID(resolver.Node.NamespaceID) &&
		validPlanID(resolver.IngressPointID) && validPlanID(resolver.ResolverID) && resolver.Generation != 0
}

func validDNSSetHeader(set domain.DNSAddressSet) bool {
	key := set.Key
	return validDNSResolver(key.Resolver) && validDNSGroupVersion(key.Group) && key.Group.TenantID == key.Resolver.Node.TenantID &&
		(key.Family == domain.PathIPv4 || key.Family == domain.PathIPv6) &&
		(set.Expiry == domain.DNSExpiryTTL || set.Expiry == domain.DNSExpiryFixed || set.Expiry == domain.DNSExpiryIdle) &&
		validPlanID(set.Snapshot.SourceID) && validPlanID(set.Snapshot.Version) && validPathDigest(set.Snapshot.Digest) &&
		set.Sequence != 0 && set.Complete && !set.ObservedAt.IsZero() && set.ObservedAt.Before(set.FreshUntil)
}

func validDNSMembers(set domain.DNSAddressSet) bool {
	if len(set.Members) > MaxDNSSetMembers {
		return false
	}
	for i, member := range set.Members {
		if !validDNSMemberAddress(member.Address, set.Key.Family) ||
			(!member.ExpiresAt.IsZero() && !set.ObservedAt.Before(member.ExpiresAt)) ||
			(i > 0 && compareDNSMembers(set.Members[i-1], member) >= 0) {
			return false
		}
		if set.Expiry == domain.DNSExpiryTTL {
			name, err := NormalizeDNSName(member.Query)
			if err != nil || name != member.Query || member.ExpiresAt.IsZero() {
				return false
			}
		} else if member.Query != "" {
			return false
		}
	}
	return true
}

func compareDNSMembers(a, b domain.DNSAddressMember) int {
	return cmp.Or(a.Address.Compare(b.Address), cmp.Compare(a.Query, b.Query))
}

func validDNSMemberAddress(address netip.Addr, family domain.PathAddressFamily) bool {
	return pathFamilyAddress(address, family) && !address.IsUnspecified() && !address.IsMulticast()
}

type dnsAlias struct {
	target string
	ttl    uint32
}

func dnsAnswerMembers(query string, answer domain.DNSAnswerObservation) ([]domain.DNSAddressMember, error) {
	if answer.Status == domain.DNSNoData || answer.Status == domain.DNSNameError {
		if len(answer.Addresses) != 0 {
			return nil, fmt.Errorf("negative DNS answer contains address records")
		}
		return nil, nil
	}
	if answer.Status != domain.DNSAnswer {
		return nil, fmt.Errorf("DNS answer is not positive or a proved negative result")
	}
	aliases := make(map[string]dnsAlias, len(answer.Aliases))
	for _, record := range answer.Aliases {
		owner, ownerErr := NormalizeDNSName(record.Owner)
		target, targetErr := NormalizeDNSName(record.Target)
		if ownerErr != nil || targetErr != nil {
			return nil, fmt.Errorf("invalid canonical name record")
		}
		ttl := dnsRecordTTL(record.TTLSeconds)
		if old, found := aliases[owner]; found {
			if old.target != target {
				return nil, fmt.Errorf("DNS answer has conflicting canonical names")
			}
			ttl = min(ttl, old.ttl)
		}
		aliases[owner] = dnsAlias{target, ttl}
	}
	terminal, ttl, err := dnsAnswerTerminal(query, aliases)
	if err != nil {
		return nil, err
	}
	var addresses []netip.Addr
	for _, record := range answer.Addresses {
		owner, err := NormalizeDNSName(record.Owner)
		if err != nil || !validAddress(record.Address) {
			return nil, fmt.Errorf("invalid DNS address record")
		}
		if _, cname := aliases[owner]; cname {
			return nil, fmt.Errorf("DNS canonical name also contains an address record")
		}
		if owner != terminal || record.Address.Is4() != (answer.Key.Family == domain.PathIPv4) {
			continue
		}
		if !validDNSMemberAddress(record.Address, answer.Key.Family) {
			return nil, fmt.Errorf("DNS address is not a usable unicast destination")
		}
		addresses = append(addresses, record.Address)
		ttl = min(ttl, dnsRecordTTL(record.TTLSeconds))
	}
	if len(addresses) == 0 {
		return nil, fmt.Errorf("DNS answer lacks a terminal address of the queried family")
	}
	if ttl == 0 {
		return nil, nil
	}
	expires := answer.ObservedAt.Add(time.Duration(ttl) * time.Second)
	members := make([]domain.DNSAddressMember, 0, len(addresses))
	for _, address := range addresses {
		members = append(members, domain.DNSAddressMember{Address: address, Query: query, ExpiresAt: expires})
	}
	return members, nil
}

func dnsAnswerTerminal(query string, aliases map[string]dnsAlias) (string, uint32, error) {
	visited := make(map[string]bool)
	name, ttl := query, uint32(math.MaxInt32)
	for {
		alias, present := aliases[name]
		if !present {
			return name, ttl, nil
		}
		if visited[name] || len(visited) == maxDNSAliasHops {
			return "", 0, fmt.Errorf("DNS canonical name chain loops or exceeds its limit")
		}
		visited[name] = true
		name, ttl = alias.target, min(ttl, alias.ttl)
	}
}

func dnsRecordTTL(seconds uint32) uint32 {
	if seconds > math.MaxInt32 {
		return 0
	}
	return seconds
}
