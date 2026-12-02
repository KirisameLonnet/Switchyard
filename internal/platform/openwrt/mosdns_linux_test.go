//go:build linux

package openwrt

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func mosDNSFixture(t *testing.T) (MosDNSBinding, []byte, domain.DNSDomainGroup) {
	t.Helper()
	binding := MosDNSBinding{
		Scope: domain.DNSResolverScope{
			Node:           domain.NodeRecoveryScope{TenantID: "tenant-a", NodeID: "router-a", NamespaceID: "root"},
			IngressPointID: "wg-clients", ResolverID: "resolver-a", Generation: 12,
		},
		ResponseSequence: "route_response",
		ClientNetworks:   []netip.Prefix{netip.MustParsePrefix("2001:db8:1::/64"), netip.MustParsePrefix("192.0.2.0/28")},
		FixedTimeout:     3 * time.Minute,
	}
	path, tag, err := MosDNSInclude(binding.Scope)
	if err != nil {
		t.Fatal(err)
	}
	config := []byte(fmt.Sprintf("include: [%s]\nplugins:\n- tag: route_response\n  type: sequence\n  args:\n  - exec: '$%s'\n", path, tag))
	matcher, err := compiler.NewDNSDomainMatcher(domain.DNSDomainGroup{
		Version: domain.DNSGroupVersion{TenantID: "tenant-a", LibraryID: "routes", GroupID: "destination", Revision: 2},
		Include: []domain.DNSDomainPattern{{Kind: domain.DNSExactName, Name: "Host.Example."}, {Kind: domain.DNSSuffix, Name: "域名.example"}},
		Exclude: []domain.DNSDomainPattern{{Kind: domain.DNSSuffix, Name: "bypass.域名.example"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return binding, config, matcher.Group()
}

func TestMosDNSPreparedFragmentIsScopedAndDeterministic(t *testing.T) {
	binding, config, group := mosDNSFixture(t)
	plan, err := PrepareMosDNSPlan(binding, "v5.3.3", config, []domain.DNSDomainGroup{group})
	if err != nil {
		t.Fatal(err)
	}
	sets := plan.Sets()
	if len(sets) != 2 || sets[0].Key.Family != domain.PathIPv4 || sets[1].Key.Family != domain.PathIPv6 || sets[0].Name == sets[1].Name {
		t.Fatalf("expected separately scoped IPv4 and IPv6 sets: %#v", sets)
	}
	for _, want := range []string{
		"full:host.example", "domain:xn--eqrt2g.example", "domain:bypass.xn--eqrt2g.example", "!qname $sy_dns_",
		"client_ip 192.0.2.0/28 2001:db8:1::/64", "qclass 1", "qtype 1", "qtype 28", "rcode 0", "has_wanted_ans",
		"nftset inet,fw4," + sets[0].Name + ",ipv4_addr,32", "nftset inet,fw4," + sets[1].Name + ",ipv6_addr,128",
	} {
		if !strings.Contains(string(plan.Include()), want) {
			t.Errorf("expected %q in fragment:\n%s", want, plan.Include())
		}
	}
	if !strings.Contains(string(plan.NFTDefinitions()), "flags timeout; timeout 180s; size 16384; comment") ||
		!strings.Contains(string(plan.NFTDefinitions()), sets[0].comment()) {
		t.Fatalf("missing owned expiring declarations: %s", plan.NFTDefinitions())
	}
	slices.Reverse(binding.ClientNetworks)
	slices.Reverse(group.Include)
	repeat, err := PrepareMosDNSPlan(binding, "v5.3.3", config, []domain.DNSDomainGroup{group})
	if err != nil || !bytes.Equal(plan.Include(), repeat.Include()) || !bytes.Equal(plan.NFTDefinitions(), repeat.NFTDefinitions()) {
		t.Fatalf("rendering depends on input ordering: %v", err)
	}
	binding.Scope.Generation++
	rebound, err := PrepareMosDNSPlan(binding, "v5.3.3", config, []domain.DNSDomainGroup{group})
	if err != nil || rebound.Sets()[0].Name == sets[0].Name || rebound.fragmentName != plan.fragmentName {
		t.Fatalf("rebind must keep the configured include while isolating its sets: %v", err)
	}
	disabled, err := PrepareMosDNSPlan(binding, "v5.3.3", config, nil)
	if err != nil || len(disabled.Sets()) != 0 || strings.Contains(string(disabled.Include()), "nftset") {
		t.Fatalf("expected an empty hook for disabled policy: %v", err)
	}
}

func TestMosDNSRequiresExistingOwnedHookAndPinnedGroup(t *testing.T) {
	binding, config, group := mosDNSFixture(t)
	_, tag, _ := MosDNSInclude(binding.Scope)
	unlocked := group
	unlocked.Version.Digest = ""
	for _, c := range []struct {
		name    string
		binding MosDNSBinding
		version string
		config  []byte
		groups  []domain.DNSDomainGroup
	}{
		{"other native build", binding, "v5.4.0", config, []domain.DNSDomainGroup{group}},
		{"unpinned group", binding, "v5.3.3", config, []domain.DNSDomainGroup{unlocked}},
		{"duplicate group", binding, "v5.3.3", config, []domain.DNSDomainGroup{group, group}},
		{"missing include", binding, "v5.3.3", bytes.ReplaceAll(config, []byte(mosDNSFragmentDirectory), []byte("/etc/mosdns/")), []domain.DNSDomainGroup{group}},
		{"missing hook", binding, "v5.3.3", bytes.ReplaceAll(config, []byte(tag), []byte("user_plugin")), []domain.DNSDomainGroup{group}},
		{"second document", binding, "v5.3.3", append(bytes.Clone(config), []byte("---\n{}\n")...), []domain.DNSDomainGroup{group}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if _, err := PrepareMosDNSPlan(c.binding, c.version, c.config, c.groups); !errors.Is(err, ErrMosDNSBinding) {
				t.Fatalf("unsafe native scope accepted: %v", err)
			}
		})
	}
	binding.ClientNetworks = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	if _, err := PrepareMosDNSPlan(binding, "v5.3.3", config, []domain.DNSDomainGroup{group}); !errors.Is(err, ErrMosDNSBinding) {
		t.Fatalf("unscoped source ranges accepted: %v", err)
	}
}

func TestMosDNSReadsFixedSetExpiryAndRejectsOutsideMembership(t *testing.T) {
	binding, config, group := mosDNSFixture(t)
	plan, err := PrepareMosDNSPlan(binding, "v5.3.3", config, []domain.DNSDomainGroup{group})
	if err != nil {
		t.Fatal(err)
	}
	set := plan.Sets()[0]
	makeDump := func(comment, address string, expiry any, flags []string) []byte {
		entry := map[string]any{"val": address}
		if expiry != nil {
			entry["expires"] = expiry
		}
		setDump := map[string]any{"family": "inet", "table": "fw4", "name": set.Name, "type": "ipv4_addr", "flags": flags,
			"size": mosDNSSetCapacity, "count": 1, "timeout": 180, "comment": comment, "elem": []any{map[string]any{"elem": entry}}}
		raw, err := json.Marshal(map[string]any{"nftables": []any{map[string]any{"metainfo": map[string]int{"json_schema_version": 1}}, map[string]any{"set": setDump}}})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	observedAt := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	good, err := readMosDNSSet(makeDump(set.comment(), "198.51.100.4", 30, []string{"timeout"}), set, binding.FixedTimeout, 4, observedAt)
	if err != nil || good.Expiry != domain.DNSExpiryFixed || good.Sequence != 4 || !good.Complete || len(good.Members) != 1 ||
		good.Members[0].Address != netip.MustParseAddr("198.51.100.4") || !good.Members[0].ExpiresAt.Equal(observedAt.Add(30*time.Second)) {
		t.Fatalf("unexpected fixed-expiry observation %#v: %v", good, err)
	}
	expired, err := readMosDNSSet(makeDump(set.comment(), "198.51.100.4", 0, []string{"timeout"}), set, binding.FixedTimeout, 5, observedAt)
	if err != nil || len(expired.Members) != 0 {
		t.Fatalf("zero remaining expiry must not appear in membership: %v", err)
	}
	for _, raw := range [][]byte{
		makeDump("third party", "198.51.100.4", 30, []string{"timeout"}),
		makeDump(set.comment(), "2001:db8::1", 30, []string{"timeout"}),
		makeDump(set.comment(), "198.51.100.4", nil, []string{"timeout"}),
		makeDump(set.comment(), "198.51.100.4", 181, []string{"timeout"}),
		makeDump(set.comment(), "198.51.100.4", 30, []string{"timeout", "interval"}),
	} {
		if _, err := readMosDNSSet(raw, set, binding.FixedTimeout, 6, observedAt); err == nil {
			t.Fatalf("unowned, invalid or nonexpiring DNS member accepted: %s", raw)
		}
	}
}
