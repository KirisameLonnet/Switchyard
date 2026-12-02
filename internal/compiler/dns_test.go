package compiler

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"switchyard/internal/domain"
)

func TestDNSDomainMatcherCanonicalBoundariesAndSourcePin(t *testing.T) {
	raw := []byte("# feed\nsuffix:Bücher.Example.\n!exact:blocked.bücher.example\nexact:Login.Example.\n")
	pin := domain.DNSDomainSourcePin{SourceID: "vendor", Format: DNSDomainListFormat, UpstreamVersion: "4", UpstreamDigest: dnsTestDigest(raw)}
	source, err := NormalizeDNSDomainSource("tenant", pin, raw)
	if err != nil {
		t.Fatal(err)
	}
	group := domain.DNSDomainGroup{
		Version: domain.DNSGroupVersion{TenantID: "tenant", LibraryID: "objects", GroupID: "site", Revision: 1},
		Include: source.Include, Exclude: source.Exclude, Sources: []domain.DNSDomainSourcePin{source.Pin},
	}
	matcher, err := NewDNSDomainMatcher(group)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		want bool
	}{
		{"Bücher.Example.", true}, {"a.xn--bcher-kva.example", true}, {"blocked.bücher.example", false},
		{"xa-xn--bcher-kva.example", false}, {"xn--bcher-kva.example.test", false},
		{"login.example", true}, {"other.login.example", false},
	} {
		got, err := matcher.MatchesName(test.name)
		if err != nil || got != test.want {
			t.Errorf("%s: got %t, want %t, error: %v", test.name, got, test.want, err)
		}
	}
	if _, err := matcher.MatchesName("https://login.example"); err == nil {
		t.Fatal("a URL is not a domain name")
	}
	normalized := matcher.Group()
	normalized.Include[0].Name = "altered.example"
	if _, err := NewDNSDomainMatcher(normalized); err == nil {
		t.Fatal("mutated patterns reused an existing digest")
	}
	if _, err := NormalizeDNSDomainSource("tenant", pin, []byte("different.example")); err == nil {
		t.Fatal("mutated bytes reused an upstream source pin")
	}
}

func TestDNSAnswerFollowsCanonicalChainAndKeepsUnexpiredCachedAddress(t *testing.T) {
	matcher, key := dnsTestGroup(t, "sites", domain.PathIPv6)
	start := time.Unix(100, 0)
	answer := dnsTestAnswer(key, start, 1)
	answer.Question = "Front.Site.Example."
	answer.Aliases = []domain.DNSAliasRecord{
		{Owner: "front.site.example", Target: "edge.example", TTLSeconds: 20},
		{Owner: "edge.example", Target: "target.example", TTLSeconds: 9},
	}
	address := netip.MustParseAddr("2001:db8::1")
	answer.Addresses = []domain.DNSAddressRecord{
		{Owner: "target.example", Address: address, TTLSeconds: 60},
		{Owner: "unrelated.example", Address: netip.MustParseAddr("2001:db8::9"), TTLSeconds: 900},
		{Owner: "target.example", Address: netip.MustParseAddr("192.0.2.10"), TTLSeconds: 900},
	}
	set, err := ApplyDNSAnswer(matcher, nil, answer)
	if err != nil || len(set.Members) != 1 || set.Members[0].Address != address ||
		set.Members[0].Query != "front.site.example" || !set.Members[0].ExpiresAt.Equal(start.Add(9*time.Second)) {
		t.Fatalf("unexpected terminal address or expiry: %+v %v", set.Members, err)
	}
	next := dnsTestAnswer(key, start.Add(time.Second), 2)
	next.Question = answer.Question
	next.Addresses = []domain.DNSAddressRecord{{Owner: "front.site.example", Address: netip.MustParseAddr("2001:db8::2"), TTLSeconds: 60}}
	updated, err := ApplyDNSAnswer(matcher, &set, next)
	if err != nil || len(updated.Members) != 2 {
		t.Fatalf("client cache lost the earlier address: %+v %v", updated.Members, err)
	}
	if old := activeDNSMembers(updated, address, start.Add(9*time.Second)); len(old) != 0 {
		t.Fatal("expired address still matches")
	}
	negative := dnsTestAnswer(key, start.Add(2*time.Second), 3)
	negative.Question, negative.Status = answer.Question, domain.DNSNameError
	unchanged, err := ApplyDNSAnswer(matcher, &updated, negative)
	if err != nil || len(unchanged.Members) != 2 {
		t.Fatalf("negative answer erased still-live address evidence: %+v %v", unchanged.Members, err)
	}
	if _, err := ApplyDNSAnswer(matcher, &unchanged, next); !errors.Is(err, ErrDNSObservationChanged) {
		t.Fatalf("late answer must be rejected: %v", err)
	}
	next = dnsTestAnswer(key, start.Add(3*time.Second), 4)
	next.Question, next.Aliases = answer.Question, answer.Aliases
	next.Aliases[1].Target = next.Question
	if _, err := ApplyDNSAnswer(matcher, &unchanged, next); err == nil {
		t.Fatal("canonical-name loop accepted")
	}
}

func TestDNSPolicyOrdersSharedIPAndDistinguishesKnownMissFromUnknown(t *testing.T) {
	_, key := dnsTestGroup(t, "domestic", domain.PathIPv4)
	_, other := dnsTestGroup(t, "remote", domain.PathIPv4)
	start := time.Unix(100, 0)
	address := netip.MustParseAddr("192.0.2.10")
	first := dnsTestNative(t, key, start, address)
	second := dnsTestNative(t, other, start, address)
	conditions := []domain.DNSRuleCondition{
		{RuleID: "remote", Groups: []domain.DNSGroupVersion{other.Group}},
		{RuleID: "local", Groups: []domain.DNSGroupVersion{key.Group}},
	}
	defaultAction := domain.Action{Kind: domain.ActionBlock}
	policy := domain.Policy{Default: &defaultAction, Rules: []domain.Rule{
		{ID: "remote", Order: 20, Action: domain.Action{Kind: domain.ActionRoute, Egress: "home"}},
		{ID: "local", Order: 10, Action: domain.Action{Kind: domain.ActionRoute, Egress: "local"}},
	}}
	flow := domain.Flow{Source: netip.MustParseAddr("198.51.100.3"), Destination: address}
	view := domain.DNSPolicyView{Resolver: key.Resolver, At: start.Add(time.Second), Sets: []domain.DNSAddressSet{second, first}}
	availability := map[string]bool{"local": true, "home": true}
	decision, err := EvaluateDNSPolicy(policy, conditions, view, flow, availability)
	if err != nil || decision.Egress != "local" || len(decision.Groups) != 1 || decision.Groups[0].Expiry != domain.DNSExpiryIdle ||
		!decision.Groups[0].Members[0].ExpiresAt.IsZero() || decision.Groups[0].Members[0].Query != "" {
		t.Fatalf("expected first-rule match with honest native evidence, got %+v %v", decision, err)
	}
	flow.Destination = netip.MustParseAddr("192.0.2.11")
	decision, err = EvaluateDNSPolicy(policy, conditions, view, flow, availability)
	if err != nil || !decision.Default || decision.Action != domain.ActionBlock {
		t.Fatalf("known membership miss must reach explicit default: %+v %v", decision, err)
	}
	view.At = first.FreshUntil
	_, err = EvaluateDNSPolicy(policy, conditions, view, flow, availability)
	var missing *UnknownDNSAddressSetError
	if !errors.As(err, &missing) || missing.RuleID != "local" {
		t.Fatalf("expired observation must not be treated as a miss: %v", err)
	}
	incomplete := first
	incomplete.Complete = false
	if _, err := AcceptNativeDNSAddressSet(key, &first, incomplete); err == nil {
		t.Fatal("incomplete snapshot accepted")
	}
}

func dnsTestDigest(raw []byte) string {
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}

func dnsTestGroup(t *testing.T, group string, family domain.PathAddressFamily) (*DNSDomainMatcher, domain.DNSAddressSetKey) {
	t.Helper()
	matcher, err := NewDNSDomainMatcher(domain.DNSDomainGroup{
		Version: domain.DNSGroupVersion{TenantID: "tenant", LibraryID: "objects", GroupID: group, Revision: 1},
		Include: []domain.DNSDomainPattern{{Kind: domain.DNSSuffix, Name: "site.example"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	scope := domain.DNSResolverScope{Node: domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "router", NamespaceID: "root"},
		IngressPointID: "lan", ResolverID: "native-resolver", Generation: 1}
	return matcher, domain.DNSAddressSetKey{Resolver: scope, Group: matcher.Group().Version, Family: family}
}

func dnsTestAnswer(key domain.DNSAddressSetKey, at time.Time, sequence uint64) domain.DNSAnswerObservation {
	id := fmt.Sprintf("resolver-event-%d", sequence)
	return domain.DNSAnswerObservation{Key: key, Sequence: sequence, Complete: true, Status: domain.DNSAnswer,
		Snapshot:   domain.PathSnapshotRef{SourceID: "resolver", Version: id, Digest: dnsTestDigest([]byte(id))},
		ObservedAt: at, FreshUntil: at.Add(30 * time.Second)}
}

func dnsTestNative(t *testing.T, key domain.DNSAddressSetKey, at time.Time, address netip.Addr) domain.DNSAddressSet {
	t.Helper()
	set, err := AcceptNativeDNSAddressSet(key, nil, domain.DNSAddressSet{
		Key: key, Expiry: domain.DNSExpiryIdle, Sequence: 1, Complete: true, ObservedAt: at, FreshUntil: at.Add(30 * time.Second),
		Snapshot: domain.PathSnapshotRef{SourceID: "native", Version: "1", Digest: dnsTestDigest([]byte(key.Group.GroupID))},
		Members:  []domain.DNSAddressMember{{Address: address}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return set
}
