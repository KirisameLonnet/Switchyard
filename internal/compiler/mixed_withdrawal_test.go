package compiler

import (
	"encoding/json"
	"net/netip"
	"reflect"
	"testing"
)

func TestWithdrawMeshDeviceIntentRetainsOtherDeviceSelectors(t *testing.T) {
	raw := []byte(`{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"block"},"addressGroups":[],"rules":[
		{"id":"remove","order":1,"match":{"sources":["192.0.2.10/32"]},"action":{"kind":"route","egress":"proxy"}},
		{"id":"keep-sibling","order":2,"match":{"sources":["192.0.2.10/32","192.0.2.11/32"]},"action":{"kind":"route","egress":"direct"}},
		{"id":"keep-negation","order":3,"match":{"sources":["192.0.2.10/32"],"negateSources":true},"action":{"kind":"block"}}]}`)
	candidate, err := WithdrawMeshDeviceIntent(raw, []netip.Addr{netip.MustParseAddr("192.0.2.10")})
	if err != nil {
		t.Fatal(err)
	}
	var got, original intentDocument
	if json.Unmarshal(candidate, &got) != nil || json.Unmarshal(raw, &original) != nil || len(got.Rules) != 2 {
		t.Fatal("unexpected withdrawal rules")
	}
	original.Rules[1].Match.Sources = []string{"192.0.2.11/32"}
	if !reflect.DeepEqual(got.Rules, original.Rules[1:]) {
		t.Fatal("withdrawal changed other devices or rules")
	}
}
