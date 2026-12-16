package sitereplication

import "testing"

func TestIntentRulesClassification(t *testing.T) {
	cases := []struct {
		key       string
		class     Class
		undecided bool
		unmatched bool
	}{
		{"tenants/t/resources/r/current", Intent, false, false},
		{"tenants/t/resources/r/versions/00000000000000000003", Intent, false, false},
		{"tenants/t/resources/r/work-index/00000000000000000003", Intent, false, false},
		{"tenants/t/resources/r/current-dns-rule-sources/current/x", Intent, false, false},
		{"tenants/t/resources/r/current-object-library-metadata/archived", Intent, false, false},
		{"tenants/t/resources/r/current-compilation-inputs-generation", Local, false, false},
		{"tenants/t/resources/r/current-device-policy-owner", Local, false, false},
		{"tenants/t/resources/r/something-new", Local, true, false},
		{"tenants/t/resources/r/audit-attempts/e1", Append, false, false},
		{"tenants/t/work/w1", Append, false, false},
		{"tenants/t/work/w1-release", Local, false, false},
		{"tenants/t/audit/w1", Append, false, false},
		{"audit-projection/t/e1", Append, false, false},
		{"tenants/t/auth/fence", Local, false, false},
		{"tenants/t/auth/snapshots/00000000000000000001", Local, false, false},
		{"tenants/t/idempotency/k", Local, false, false},
		{"tenants/t/policy-packages/p/draft", Intent, false, false},
		{"tenants/t/nodes/n/namespaces/ns/egress-switch/p/g/history/00000000000000000001", Append, false, false},
		{"tenants/t/nodes/n/namespaces/ns/egress-switch/p/g/alerts/00000000000000000001", Append, false, false},
		{"tenants/t/nodes/n/namespaces/ns/egress-switch/p/g", Local, false, false},
		{"tenants/t/nodes/n/namespaces/ns/routed-current", Local, false, false},
		{"tenants/t/nodes/n/namespaces/ns/device-policy/versions/1", Intent, false, false},
		{"tenants/t/routed-receipts/x", Local, false, false},
		{"authority/writer-head", Local, false, false},
		{"tenants/t/inventory/node-enrollments/e1", Intent, false, false},
		{"tenants/t/inventory/node-retirements/n/ns/a/o", Intent, false, false},
		{"node-enrollment-certificates/abc", Intent, false, false},
		{"site-trust/c2l0ZQ", Intent, false, false},
		{"tenants/t/device-policy-targets/x", Local, false, false},
		{"tenants/t/inventory/node-rebinds/e1", Local, false, false},
		{"brand-new-family/x", Local, false, true},
	}
	for _, c := range cases {
		got := Classify(IntentRules, c.key)
		if got.Class != c.class || got.Undecided != c.undecided || got.Unmatched != c.unmatched {
			t.Errorf("%s => %+v, want class %v undecided %v unmatched %v", c.key, got, c.class, c.undecided, c.unmatched)
		}
	}
	if got := Classify(RecoveryRules, "authority/writer-head/epochs/x"); got.Class != Local {
		t.Fatal("recovery authority must be local")
	}
}

func TestShapeGroupsIdentifiers(t *testing.T) {
	a := Shape(IntentRules, "tenants/abc/new-family/x")
	b := Shape(IntentRules, "tenants/zzz/new-family/y")
	if a != b || a != "tenants/*/*/*" {
		t.Fatalf("%q %q", a, b)
	}
}
