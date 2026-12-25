package compiler

import (
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"testing"

	"switchyard/internal/domain"
)

func testLibrary(t *testing.T) domain.ObjectLibraryIntent {
	t.Helper()
	library, err := ParseObjectLibraryIntent("tenant-a", []byte(`{"schemaVersion":"switchyard.object-library.v1","tenantId":"tenant-a","libraryId":"regional",
		"addressGroups":[{"id":"manual","members":[{"id":"prefix:10.0.0.0/8","prefix":"10.0.0.0/8"}]}],"ruleSources":[{"sourceId":"chnroutes","groupId":"chnroutes-group",
		"upstreamVersion":"seed-0001","upstreamSha256":"`+digestOf("seed")+`"}],
		"serviceGroups":[{"id":"web","name":"web","protocols":[6],"destinationPorts":[{"first":443,"last":443}]}],
		"egressGroups":[{"id":"wan","name":"wan","egressIds":["`+registeredEgress(t)+`"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	return library
}

func digestOf(value string) string { return objectLibraryDigest([]byte(value)) }

func registeredEgress(t *testing.T) string {
	t.Helper()
	return domain.RegisteredEgressID("tenant-a", "operator", "operation")
}

func TestRepinFollowingPolicyMovesLibraryPinAndMirroredGroup(t *testing.T) {
	library := testLibrary(t)
	draft := []byte(`{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant-a","defaultAction":{"kind":"block"},
		"addressGroups":[{"tenantId":"tenant-a","id":"chnroutes-group","members":[{"id":"prefix:1.0.1.0/24","prefix":"1.0.1.0/24"}]}],
		"rules":[{"id":"chnroutes","order":1,
			"match":{"sourceGroups":[{"tenantId":"tenant-a","groupId":"chnroutes-group"}],
				"serviceGroup":{"tenantId":"tenant-a","libraryId":"regional","revision":1,"sha256":"` + digestOf("one") + `","definition":{"id":"web","name":"web","protocols":[6],"destinationPorts":[{"first":443,"last":443}]}}},
			"action":{"kind":"route","egress":"` + registeredEgress(t) + `","egressGroup":{"tenantId":"tenant-a","libraryId":"regional","revision":1,"sha256":"` + digestOf("one") + `","groupId":"wan"}}}]}`)
	refreshed := []netip.Prefix{netip.MustParsePrefix("1.0.1.0/24"), netip.MustParsePrefix("1.0.16.0/20")}
	raw, err := RepinFollowingPolicy("tenant-a", "regional", 7, digestOf("seven"), &library, map[string][]netip.Prefix{"chnroutes-group": refreshed}, draft)
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		AddressGroups []struct {
			Members []struct {
				ID     string  `json:"id"`
				Prefix string  `json:"prefix"`
				Group  *string `json:"group"`
			} `json:"members"`
		} `json:"addressGroups"`
		Rules []struct {
			Match struct {
				ServiceGroup struct {
					Revision string `json:"revision"`
					Digest   string `json:"sha256"`
				} `json:"serviceGroup"`
			} `json:"match"`
			Action struct {
				EgressGroup struct {
					Revision string `json:"revision"`
					Digest   string `json:"sha256"`
				} `json:"egressGroup"`
			} `json:"action"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	if len(document.AddressGroups) != 1 || len(document.AddressGroups[0].Members) != 2 ||
		document.AddressGroups[0].Members[1].Prefix != "1.0.16.0/20" || document.AddressGroups[0].Members[1].Group != nil {
		t.Fatalf("mirrored group: %+v", document.AddressGroups)
	}
	if document.Rules[0].Match.ServiceGroup.Revision != "7" || document.Rules[0].Match.ServiceGroup.Digest != digestOf("seven") ||
		document.Rules[0].Action.EgressGroup.Revision != "7" || document.Rules[0].Action.EgressGroup.Digest != digestOf("seven") {
		t.Fatalf("pins: %+v", document.Rules[0])
	}
	if _, err := AnalyzePolicyDraftSnapshot("tenant-a", domain.Snapshot{Kind: domain.SnapshotIntent,
		Version: "followed", Digest: digestOf(string(raw)), Content: raw}); err != nil {
		t.Fatalf("rewritten draft no longer compiles: %v", err)
	}
}

func TestRepinFollowingPolicyRejectsUnrelatedDraft(t *testing.T) {
	library := testLibrary(t)
	draft := []byte(`{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant-a","defaultAction":{"kind":"block"},
		"addressGroups":[],"rules":[{"id":"own","order":1,"match":{},"action":{"kind":"block"}}]}`)
	if _, err := RepinFollowingPolicy("tenant-a", "regional", 2, digestOf("two"), &library, nil, draft); err == nil {
		t.Fatal("unrelated draft was re-pinned")
	}
	if _, err := RepinFollowingPolicy("tenant-a", "regional", 0, digestOf("two"), &library, nil, draft); err == nil {
		t.Fatal("zero revision accepted")
	}
	if _, err := RepinFollowingPolicy("tenant-a", "regional", 2, "not-a-digest", &library, nil, draft); err == nil {
		t.Fatal("invalid digest accepted")
	}
}

func TestRepinFollowingPolicyPreservesDNSDomainGroupPins(t *testing.T) {
	library := testLibrary(t)
	dnsDigest := digestOf("dns-group-v1")
	draft := []byte(`{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant-a","defaultAction":{"kind":"block"},
		"addressGroups":[{"tenantId":"tenant-a","id":"chnroutes-group","members":[{"id":"prefix:1.0.1.0/24","prefix":"1.0.1.0/24"}]}],
		"rules":[
			{"id":"dns","order":1,"match":{"destinationDomainGroups":[{"tenantId":"tenant-a","libraryId":"regional","groupId":"domain-group-a","revision":"1","sha256":"` + dnsDigest + `"}]},"action":{"kind":"route","egress":"` + registeredEgress(t) + `"}},
			{"id":"chnroutes","order":2,"match":{"destinationGroups":[{"tenantId":"tenant-a","groupId":"chnroutes-group"}]},"action":{"kind":"route","egress":"` + registeredEgress(t) + `"}}
		]}`)
	refreshed := []netip.Prefix{netip.MustParsePrefix("1.0.1.0/24"), netip.MustParsePrefix("1.0.16.0/20")}
	raw, err := RepinFollowingPolicy("tenant-a", "regional", 7, digestOf("seven"), &library, map[string][]netip.Prefix{"chnroutes-group": refreshed}, draft)
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Rules []struct {
			Match struct {
				DestinationDomainGroups []struct {
					Revision string `json:"revision"`
					Digest   string `json:"sha256"`
				} `json:"destinationDomainGroups"`
			} `json:"match"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	if len(document.Rules) != 2 || len(document.Rules[0].Match.DestinationDomainGroups) != 1 ||
		document.Rules[0].Match.DestinationDomainGroups[0].Revision != "1" ||
		document.Rules[0].Match.DestinationDomainGroups[0].Digest != dnsDigest {
		t.Fatalf("DNS domain group pin was unexpectedly rewritten: %+v", document.Rules[0].Match.DestinationDomainGroups)
	}
}

func TestRepinFollowingPolicyReportsUnaffectedFollowers(t *testing.T) {
	library := testLibrary(t)
	dns := []byte(`{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant-a","defaultAction":{"kind":"block"},"addressGroups":[],
		"rules":[{"id":"dns","order":1,"match":{"destinationDomainGroups":[{"tenantId":"tenant-a","libraryId":"regional","groupId":"domains","revision":"1","sha256":"` +
		digestOf("domains") + `"}]},"action":{"kind":"block"}}]}`)
	// Mirrors a rule-source group of the library which this refresh did not change.
	otherSource := []byte(`{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant-a","defaultAction":{"kind":"block"},
		"addressGroups":[{"tenantId":"tenant-a","id":"chnroutes-group","members":[]}],"rules":[]}`)
	for _, draft := range [][]byte{dns, otherSource} {
		if _, err := RepinFollowingPolicy("tenant-a", "regional", 2, digestOf("two"), &library, nil, draft); !errors.Is(err, ErrFollowingPolicyUnaffected) {
			t.Fatalf("valid follower: %v", err)
		}
	}
	if _, err := RepinFollowingPolicy("tenant-a", "elsewhere", 2, digestOf("two"), nil, nil, dns); !errors.Is(err, domain.ErrPolicyPackageInvalid) {
		t.Fatalf("draft not using the library: %v", err)
	}
}

func TestRepinFollowingPolicyKeepsLinkedAddressGroupsAsAuthored(t *testing.T) {
	library := testLibrary(t)
	linked := `{"tenantId":"tenant-a","id":"chnroutes-group","library":{"tenantId":"tenant-a","libraryId":"regional","revision":"1","sha256":"` +
		digestOf("one") + `"},"members":[{"id":"prefix:1.0.1.0/24","prefix":"1.0.1.0/24"}]}`
	draft := func(action string) []byte {
		return []byte(`{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant-a","defaultAction":` + action + `,"addressGroups":[` + linked + `],"rules":[]}`)
	}
	refreshed := map[string][]netip.Prefix{"chnroutes-group": {netip.MustParsePrefix("1.0.16.0/20")}}
	if _, err := RepinFollowingPolicy("tenant-a", "regional", 2, digestOf("two"), &library, refreshed, draft(`{"kind":"block"}`)); !errors.Is(err, ErrFollowingPolicyUnaffected) {
		t.Fatalf("linked-only follower: %v", err)
	}
	egress := `{"kind":"route","egress":"` + registeredEgress(t) + `","egressGroup":{"tenantId":"tenant-a","libraryId":"regional","revision":"1","sha256":"` + digestOf("one") + `","groupId":"wan"}}`
	raw, err := RepinFollowingPolicy("tenant-a", "regional", 2, digestOf("two"), &library, refreshed, draft(egress))
	if err != nil {
		t.Fatal(err)
	}
	var got, want struct{ AddressGroups []any }
	if json.Unmarshal(raw, &got) != nil || json.Unmarshal(draft(egress), &want) != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("linked group was rewritten: %s", raw)
	}
}
