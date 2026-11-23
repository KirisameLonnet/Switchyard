package compiler

import (
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func addressRef(tenant, group string) domain.AddressGroupRef {
	return domain.AddressGroupRef{TenantID: tenant, GroupID: group}
}

func TestExpandAddressGroupsEnforcesWorkAndDepthLimits(t *testing.T) {
	t.Run("depth", func(t *testing.T) {
		library := make([]domain.AddressGroup, MaxAddressGroupDepth+1)
		for i := range library {
			library[i] = domain.AddressGroup{TenantID: "t", ID: fmt.Sprint(i)}
			if i < len(library)-1 {
				library[i].Members = []domain.AddressGroupMember{addressLink("next", "t", fmt.Sprint(i+1))}
			} else {
				library[i].Members = []domain.AddressGroupMember{addressLeaf("leaf", "192.0.2.0/24")}
			}
		}
		got, err := ExpandAddressGroups("t", library, []domain.AddressGroupRef{addressRef("t", "0")})
		if got != nil || err == nil || !strings.Contains(err.Error(), "maximum depth") {
			t.Fatalf("got %#v, %v; want depth error with no result", got, err)
		}
		library[MaxAddressGroupDepth-1].Members = []domain.AddressGroupMember{addressLeaf("leaf", "192.0.2.0/24")}
		if got, err = ExpandAddressGroups("t", library, []domain.AddressGroupRef{addressRef("t", "0")}); err != nil || len(got) != 1 {
			t.Fatalf("maximum allowed depth: got %#v, %v", got, err)
		}
	})
	t.Run("work", func(t *testing.T) {
		members := make([]domain.AddressGroupMember, MaxAddressGroupWork)
		for i := range members {
			members[i] = addressLeaf(fmt.Sprint(i), "192.0.2.0/24")
		}
		library := []domain.AddressGroup{{TenantID: "t", ID: "a", Members: members}}
		got, err := ExpandAddressGroups("t", library, []domain.AddressGroupRef{addressRef("t", "a")})
		if got != nil || err == nil || !strings.Contains(err.Error(), "maximum work") {
			t.Fatalf("got %#v, %v; want work error with no result", got, err)
		}
		library[0].Members = members[:len(members)-1]
		if got, err = ExpandAddressGroups("t", library, []domain.AddressGroupRef{addressRef("t", "a")}); err != nil || len(got) != 1 || len(got[0].Sources) != MaxAddressGroupWork-1 {
			t.Fatalf("maximum allowed work: got %d addresses, %v", len(got), err)
		}
	})
}

func TestExpandAddressGroupsIgnoresOtherTenantsData(t *testing.T) {
	library := []domain.AddressGroup{
		{TenantID: "t", ID: "a", Members: []domain.AddressGroupMember{addressLeaf("good", "192.0.2.0/24")}},
		{TenantID: "other", ID: "duplicate"},
		{TenantID: "other", ID: "duplicate"},
		{TenantID: "other", ID: ""},
		{TenantID: "", ID: ""},
	}
	for i := 0; i < MaxAddressGroupWork; i++ {
		library = append(library, domain.AddressGroup{TenantID: "other"})
	}
	got, err := ExpandAddressGroups("t", library, []domain.AddressGroupRef{addressRef("t", "a")})
	if err != nil || len(got) != 1 || got[0].Prefix != netip.MustParsePrefix("192.0.2.0/24") {
		t.Fatalf("unrelated tenant data affected expansion: got %#v, %v", got, err)
	}
}

func addressLink(id, tenant, group string) domain.AddressGroupMember {
	ref := addressRef(tenant, group)
	return domain.AddressGroupMember{ID: id, Group: &ref}
}

func addressLeaf(id, prefix string) domain.AddressGroupMember {
	return domain.AddressGroupMember{ID: id, Prefix: netip.MustParsePrefix(prefix)}
}

func TestExpandAddressGroupsRetainsDiamondSourcesAndCanonicalOrder(t *testing.T) {
	library := []domain.AddressGroup{
		{TenantID: "t", ID: "root", Members: []domain.AddressGroupMember{
			addressLink("b", "t", "right"), addressLink("a", "t", "left"), addressLeaf("ipv6", "2001:db8::/32"),
		}},
		{TenantID: "t", ID: "left", Members: []domain.AddressGroupMember{addressLink("shared", "t", "leaf")}},
		{TenantID: "t", ID: "right", Members: []domain.AddressGroupMember{addressLink("shared", "t", "leaf")}},
		{TenantID: "t", ID: "leaf", Members: []domain.AddressGroupMember{
			addressLeaf("host-bits", "192.0.2.99/24"), addressLeaf("duplicate", "192.0.2.0/24"),
		}},
	}
	want := []domain.ResolvedAddress{
		{Prefix: netip.MustParsePrefix("192.0.2.0/24"), Sources: []domain.AddressGroupSource{
			{TenantID: "t", Path: []domain.AddressGroupStep{{GroupID: "root", MemberID: "a"}, {GroupID: "left", MemberID: "shared"}, {GroupID: "leaf", MemberID: "duplicate"}}},
			{TenantID: "t", Path: []domain.AddressGroupStep{{GroupID: "root", MemberID: "a"}, {GroupID: "left", MemberID: "shared"}, {GroupID: "leaf", MemberID: "host-bits"}}},
			{TenantID: "t", Path: []domain.AddressGroupStep{{GroupID: "root", MemberID: "b"}, {GroupID: "right", MemberID: "shared"}, {GroupID: "leaf", MemberID: "duplicate"}}},
			{TenantID: "t", Path: []domain.AddressGroupStep{{GroupID: "root", MemberID: "b"}, {GroupID: "right", MemberID: "shared"}, {GroupID: "leaf", MemberID: "host-bits"}}},
		}},
		{Prefix: netip.MustParsePrefix("2001:db8::/32"), Sources: []domain.AddressGroupSource{
			{TenantID: "t", Path: []domain.AddressGroupStep{{GroupID: "root", MemberID: "ipv6"}}},
		}},
	}
	refs := []domain.AddressGroupRef{addressRef("t", "root"), addressRef("t", "root")}
	got, err := ExpandAddressGroups("t", library, refs)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, %v; want %#v", got, err, want)
	}
	// Reordering groups and group members cannot change the result.
	library[0].Members[0], library[0].Members[1] = library[0].Members[1], library[0].Members[0]
	library[0], library[3] = library[3], library[0]
	again, err := ExpandAddressGroups("t", library, refs[:1])
	if err != nil || !reflect.DeepEqual(again, want) {
		t.Fatalf("reordered got %#v, %v; want %#v", again, err, want)
	}
}

func TestExpandAddressGroupsRejectsInvalidInputWithoutPartialResult(t *testing.T) {
	tests := []struct {
		name    string
		tenant  string
		library []domain.AddressGroup
		refs    []domain.AddressGroupRef
		message string
	}{
		{"missing tenant", "", nil, []domain.AddressGroupRef{addressRef("t", "a")}, "tenant ID"},
		{"missing refs", "t", nil, nil, "reference"},
		{"missing group", "t", nil, []domain.AddressGroupRef{addressRef("t", "a")}, "not found"},
		{"cross tenant root", "t", nil, []domain.AddressGroupRef{addressRef("other", "a")}, "different tenant"},
		{"duplicate group", "t", []domain.AddressGroup{{TenantID: "t", ID: "a"}, {TenantID: "t", ID: "a"}}, []domain.AddressGroupRef{addressRef("t", "a")}, "duplicate"},
		{"empty group", "t", []domain.AddressGroup{{TenantID: "t", ID: "a"}}, []domain.AddressGroupRef{addressRef("t", "a")}, "empty"},
		{"duplicate member", "t", []domain.AddressGroup{{TenantID: "t", ID: "a", Members: []domain.AddressGroupMember{addressLeaf("x", "192.0.2.0/24"), addressLeaf("x", "198.51.100.0/24")}}}, []domain.AddressGroupRef{addressRef("t", "a")}, "unique"},
		{"unknown member target", "t", []domain.AddressGroup{{TenantID: "t", ID: "a", Members: []domain.AddressGroupMember{addressLeaf("ok", "192.0.2.0/24"), addressLink("x", "t", "missing")}}}, []domain.AddressGroupRef{addressRef("t", "a")}, "not found"},
		{"cross tenant nested", "t", []domain.AddressGroup{{TenantID: "t", ID: "a", Members: []domain.AddressGroupMember{addressLink("x", "other", "b")}}, {TenantID: "other", ID: "b", Members: []domain.AddressGroupMember{addressLeaf("y", "192.0.2.0/24")}}}, []domain.AddressGroupRef{addressRef("t", "a")}, "different tenant"},
		{"self cycle", "t", []domain.AddressGroup{{TenantID: "t", ID: "a", Members: []domain.AddressGroupMember{addressLink("x", "t", "a")}}}, []domain.AddressGroupRef{addressRef("t", "a")}, "cycle"},
		{"indirect cycle", "t", []domain.AddressGroup{{TenantID: "t", ID: "a", Members: []domain.AddressGroupMember{addressLink("x", "t", "b")}}, {TenantID: "t", ID: "b", Members: []domain.AddressGroupMember{addressLink("y", "t", "a")}}}, []domain.AddressGroupRef{addressRef("t", "a")}, "cycle"},
		{"missing value", "t", []domain.AddressGroup{{TenantID: "t", ID: "a", Members: []domain.AddressGroupMember{{ID: "x"}}}}, []domain.AddressGroupRef{addressRef("t", "a")}, "invalid prefix"},
		{"mapped prefix", "t", []domain.AddressGroup{{TenantID: "t", ID: "a", Members: []domain.AddressGroupMember{addressLeaf("x", "::ffff:192.0.2.0/120")}}}, []domain.AddressGroupRef{addressRef("t", "a")}, "invalid prefix"},
		{"both value types", "t", []domain.AddressGroup{{TenantID: "t", ID: "a", Members: []domain.AddressGroupMember{func() domain.AddressGroupMember {
			m := addressLink("x", "t", "b")
			m.Prefix = netip.MustParsePrefix("192.0.2.0/24")
			return m
		}()}}}, []domain.AddressGroupRef{addressRef("t", "a")}, "both"},
		{"invalid nonzero prefix and group", "t", []domain.AddressGroup{{TenantID: "t", ID: "a", Members: []domain.AddressGroupMember{func() domain.AddressGroupMember {
			m := addressLink("x", "t", "b")
			m.Prefix = netip.PrefixFrom(netip.MustParseAddr("192.0.2.1"), 33)
			return m
		}()}}, {TenantID: "t", ID: "b", Members: []domain.AddressGroupMember{addressLeaf("y", "192.0.2.0/24")}}}, []domain.AddressGroupRef{addressRef("t", "a")}, "both"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ExpandAddressGroups(tt.tenant, tt.library, tt.refs)
			if err == nil || !strings.Contains(err.Error(), tt.message) || got != nil {
				t.Fatalf("got %#v, %v; want nil and error containing %q", got, err, tt.message)
			}
		})
	}
}

func TestExpandAddressGroupsDoesNotModifyInputs(t *testing.T) {
	ref := addressRef("t", "a")
	library := []domain.AddressGroup{{TenantID: "t", ID: "a", Members: []domain.AddressGroupMember{addressLeaf("x", "192.0.2.8/24")}}}
	got, err := ExpandAddressGroups("t", library, []domain.AddressGroupRef{ref})
	if err != nil {
		t.Fatal(err)
	}
	if library[0].Members[0].Prefix != netip.MustParsePrefix("192.0.2.8/24") {
		t.Fatal("input prefix was mutated")
	}
	got[0].Sources[0].Path[0].MemberID = "changed"
	if library[0].Members[0].ID != "x" {
		t.Fatal("result aliases input")
	}
}

func TestExpandedPrefixesCanBeAssociatedWithRuleIdentity(t *testing.T) {
	library := []domain.AddressGroup{{TenantID: "t", ID: "destinations", Members: []domain.AddressGroupMember{addressLeaf("subnet", "198.51.100.0/24")}}}
	resolved, err := ExpandAddressGroups("t", library, []domain.AddressGroupRef{addressRef("t", "destinations")})
	if err != nil {
		t.Fatal(err)
	}
	defaultAction := domain.Action{Kind: domain.ActionBlock}
	policy := domain.Policy{Default: &defaultAction, Rules: []domain.Rule{{
		ID: "rule-42", Order: 10,
		Match:  domain.Match{Destinations: []netip.Prefix{resolved[0].Prefix}},
		Action: domain.Action{Kind: domain.ActionRoute, Egress: "egress-1"},
	}}}
	flow := domain.Flow{Source: netip.MustParseAddr("192.0.2.1"), Destination: netip.MustParseAddr("198.51.100.7")}
	got, err := EvaluatePolicy(policy, flow, map[string]bool{"egress-1": true})
	if err != nil || got.RuleID != "rule-42" || got.Egress != "egress-1" {
		t.Fatalf("got %#v, %v", got, err)
	}
	if resolved[0].Sources[0].Path[0] != (domain.AddressGroupStep{GroupID: "destinations", MemberID: "subnet"}) {
		t.Fatalf("lost group origin: %#v", resolved[0].Sources)
	}
}
