package opnsense

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

const dnsmasqPFSnapshotLifetime = 30 * time.Second

func decodeDnsmasqPFTable(raw string, plan DnsmasqPFPlan, alias DnsmasqPFAlias, sequence uint64, observedAt time.Time) ([]domain.DNSAddressSet, error) {
	if len(raw) > 4<<20 || sequence == 0 || !validDnsmasqPFBinding(plan.binding) {
		return nil, ErrDnsmasqPF
	}
	members := map[domain.PathAddressFamily][]domain.DNSAddressMember{}
	count := 0
	for line := range strings.SplitSeq(raw, "\n") {
		entry := strings.TrimSpace(line)
		if entry == "" {
			continue
		}
		count++
		if count > compiler.MaxDNSSetMembers {
			return nil, fmt.Errorf("%w: native DNS alias exceeds membership budget", ErrDnsmasqPF)
		}
		address, err := netip.ParseAddr(entry)
		if err != nil {
			prefix, err := netip.ParsePrefix(entry)
			if err != nil || prefix.Bits() != prefix.Addr().BitLen() {
				return nil, fmt.Errorf("%w: native DNS alias contains a non-host entry", ErrDnsmasqPF)
			}
			address = prefix.Addr()
		}
		family := domain.PathIPv4
		if address.Is6() {
			family = domain.PathIPv6
		}
		members[family] = append(members[family], domain.DNSAddressMember{Address: address})
	}
	result := make([]domain.DNSAddressSet, 0, 2)
	for _, family := range []domain.PathAddressFamily{domain.PathIPv4, domain.PathIPv6} {
		key := domain.DNSAddressSetKey{Resolver: plan.binding.Scope, Group: alias.Group, Family: family}
		view := domain.DNSAddressSet{Key: key, Expiry: domain.DNSExpiryIdle, Sequence: sequence,
			Snapshot:   domain.PathSnapshotRef{SourceID: alias.Name, Version: strconv.FormatUint(sequence, 10), Digest: dnsmasqPFDigest([]byte(raw))},
			ObservedAt: observedAt, FreshUntil: observedAt.Add(dnsmasqPFSnapshotLifetime), Complete: true, Members: members[family]}
		snapshot, err := compiler.AcceptNativeDNSAddressSet(key, nil, view)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid PF alias membership: %v", ErrDnsmasqPF, err)
		}
		result = append(result, snapshot)
	}
	return result, nil
}
