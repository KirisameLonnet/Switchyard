package compiler

import (
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func rpdbFixture() domain.LinuxRPDBInput {
	scope := linuxScope()
	evidence := linuxEvidence()
	in := domain.LinuxRPDBInput{TenantID: "tenant", Scope: scope, Family: domain.LinuxIPv4, MarkValue: 0x10, MarkMask: 0xf0, Table: 1000, LookupPriority: 100, TerminalPriority: 110, MarkLeaseID: "mark", TableLeaseID: "table", LookupLeaseID: "lookup", TerminalLeaseID: "terminal", RuleEvidence: evidence, LeaseEvidence: evidence, ObservationEvidence: evidence, Consistent: true}
	in.Rules = []domain.LinuxRPDBRule{
		{Priority: 100, Selector: domain.LinuxRPDBMark, MarkValue: 0x10, MarkMask: 0xf0, Action: domain.LinuxRPDBLookup, Table: 1000, SourceID: "lookup-src", Owner: domain.LinuxOwnerLease, TenantID: "tenant", LeaseID: "lookup"},
		{Priority: 110, Selector: domain.LinuxRPDBMark, MarkValue: 0x10, MarkMask: 0xf0, Action: domain.LinuxRPDBUnreachable, SourceID: "terminal-src", Owner: domain.LinuxOwnerLease, TenantID: "tenant", LeaseID: "terminal"},
		{Priority: 32766, Selector: domain.LinuxRPDBAny, Action: domain.LinuxRPDBLookup, Table: 254},
	}
	values := []domain.LinuxResourceValue{{Kind: domain.LinuxMarkMask, Family: domain.LinuxAllFamilies, Mask: 0xf0}, {Kind: domain.LinuxRouteTable, Family: domain.LinuxIPv4, Number: 1000}, {Kind: domain.LinuxRulePriority, Family: domain.LinuxIPv4, Number: 100}, {Kind: domain.LinuxRulePriority, Family: domain.LinuxIPv4, Number: 110}}
	ids := []string{"mark", "table", "lookup", "terminal"}
	for i, v := range values {
		in.Leases = append(in.Leases, domain.LinuxResourceLease{TenantID: "tenant", Scope: scope, LeaseID: ids[i], Value: v})
	}
	for i := 2; i < 4; i++ {
		in.Observed = append(in.Observed, domain.LinuxObservedResource{Scope: scope, Value: values[i], SourceID: ids[i] + "-src", Owner: domain.LinuxOwnerLease, TenantID: "tenant", LeaseID: ids[i]})
	}
	return in
}
func TestRPDBPatternAndStableOrder(t *testing.T) {
	in := rpdbFixture()
	want, err := DiagnoseLinuxRPDB(in)
	if err != nil || want.Status != domain.LinuxRPDBPatternObserved || len(want.Diagnostics) != 0 {
		t.Fatalf("unexpected: %+v %v", want, err)
	}
	rng := rand.New(rand.NewSource(123))
	for i := 0; i < 20; i++ {
		rng.Shuffle(len(in.Rules), func(i, j int) { in.Rules[i], in.Rules[j] = in.Rules[j], in.Rules[i] })
		rng.Shuffle(len(in.Leases), func(i, j int) { in.Leases[i], in.Leases[j] = in.Leases[j], in.Leases[i] })
		rng.Shuffle(len(in.Observed), func(i, j int) { in.Observed[i], in.Observed[j] = in.Observed[j], in.Observed[i] })
		got, err := DiagnoseLinuxRPDB(in)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("unstable: %+v %v", got, err)
		}
	}
}

func TestRPDBDifferentRulesAtSamePriorityAreOrderIndependent(t *testing.T) {
	for _, tc := range []struct {
		name, code string
		change     func(*domain.LinuxRPDBInput)
	}{
		{"lookup tables differ", "lookup-rule-missing-or-mismatched", func(in *domain.LinuxRPDBInput) {
			rule := in.Rules[0]
			rule.Table = 2000
			in.Rules = append(in.Rules, rule)
		}},
		{"terminal actions differ", "terminal-rule-missing-or-mismatched", func(in *domain.LinuxRPDBInput) {
			rule := in.Rules[1]
			rule.Action = domain.LinuxRPDBLookup
			rule.Table = 254
			in.Rules = append(in.Rules, rule)
		}},
		{"unsupported duplicate", "lookup-rule-missing-or-mismatched", func(in *domain.LinuxRPDBInput) {
			rule := in.Rules[0]
			rule.Unsupported = true
			in.Rules = append(in.Rules, rule)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := rpdbFixture()
			tc.change(&in)
			want, err := DiagnoseLinuxRPDB(in)
			if err != nil || want.Status != domain.LinuxRPDBUnknown || !containsRPDB(want.Diagnostics, "duplicate-rule-priority") || !containsRPDB(want.Diagnostics, tc.code) {
				t.Fatalf("ambiguous priority was not unknown: %+v %v", want, err)
			}
			rng := rand.New(rand.NewSource(456))
			for i := 0; i < 30; i++ {
				rng.Shuffle(len(in.Rules), func(i, j int) { in.Rules[i], in.Rules[j] = in.Rules[j], in.Rules[i] })
				got, err := DiagnoseLinuxRPDB(in)
				if err != nil || !reflect.DeepEqual(got, want) {
					t.Fatalf("ambiguous priority changed with order: %+v %v; want %+v", got, err, want)
				}
			}
		})
	}
}
func TestRPDBUnknownCases(t *testing.T) {
	tests := []struct {
		name, code string
		change     func(*domain.LinuxRPDBInput)
	}{
		{"incomplete rule evidence", "rpdb-evidence-unknown", func(i *domain.LinuxRPDBInput) { i.RuleEvidence.Complete = false }},
		{"wrong evidence scope", "rpdb-evidence-unknown", func(i *domain.LinuxRPDBInput) { i.RuleEvidence.Scope.NodeID = "other" }},
		{"unknown lease freshness", "resource-ownership-unknown", func(i *domain.LinuxRPDBInput) { i.LeaseEvidence.Fresh = false }},
		{"missing terminal", "terminal-rule-missing-or-mismatched", func(i *domain.LinuxRPDBInput) { i.Rules = i.Rules[:1] }},
		{"wrong table", "lookup-rule-missing-or-mismatched", func(i *domain.LinuxRPDBInput) { i.Rules[0].Table = 254 }},
		{"wrong mark", "terminal-rule-missing-or-mismatched", func(i *domain.LinuxRPDBInput) { i.Rules[1].MarkMask = 0xff }},
		{"earlier broad selector", "earlier-rule-may-interfere", func(i *domain.LinuxRPDBInput) {
			i.Rules = append(i.Rules, domain.LinuxRPDBRule{Priority: 90, Selector: domain.LinuxRPDBAny, Action: domain.LinuxRPDBLookup, Table: 254})
		}},
		{"between overlapping selector", "earlier-rule-may-interfere", func(i *domain.LinuxRPDBInput) {
			i.Rules = append(i.Rules, domain.LinuxRPDBRule{Priority: 105, Selector: domain.LinuxRPDBMark, MarkValue: 0, MarkMask: 0x80, Action: domain.LinuxRPDBLookup, Table: 254})
		}},
		{"terminal after main", "earlier-rule-may-interfere", func(i *domain.LinuxRPDBInput) {
			i.TerminalPriority = 32767
			i.Rules[1].Priority = 32767
			i.Leases[3].Value.Number = 32767
			i.Observed[1].Value.Number = 32767
		}},
		{"goto or suppress", "unsupported-rule-semantics", func(i *domain.LinuxRPDBInput) {
			i.Rules = append(i.Rules, domain.LinuxRPDBRule{Priority: 30000, Unsupported: true})
		}},
		{"unknown selector", "unsupported-rule-semantics", func(i *domain.LinuxRPDBInput) { i.Rules[0].Selector = "interface" }},
		{"duplicate priority", "duplicate-rule-priority", func(i *domain.LinuxRPDBInput) { i.Rules = append(i.Rules, i.Rules[0]) }},
		{"missing observation", "lookup-owner-unknown", func(i *domain.LinuxRPDBInput) { i.Observed = i.Observed[1:] }},
		{"owner mismatch", "terminal-owner-unknown", func(i *domain.LinuxRPDBInput) { i.Rules[1].TenantID = "other" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := rpdbFixture()
			tt.change(&in)
			result, err := DiagnoseLinuxRPDB(in)
			if err != nil || result.Status != domain.LinuxRPDBUnknown || !containsRPDB(result.Diagnostics, tt.code) {
				t.Fatalf("got %+v %v", result, err)
			}
		})
	}
}
func containsRPDB(values []string, value string) bool {
	for _, v := range values {
		if v == value {
			return true
		}
	}
	return false
}
func TestRPDBMaskDisjointnessAndOwnershipConflict(t *testing.T) {
	in := rpdbFixture()
	in.Rules[1].Action = domain.LinuxRPDBProhibit
	in.Rules = append(in.Rules, domain.LinuxRPDBRule{Priority: 50, Selector: domain.LinuxRPDBMark, MarkValue: 0x20, MarkMask: 0xf0, Action: domain.LinuxRPDBLookup, Table: 254})
	result, err := DiagnoseLinuxRPDB(in)
	if err != nil || result.Status != domain.LinuxRPDBPatternObserved {
		t.Fatalf("disjoint rule: %+v %v", result, err)
	}
	in.Leases = append(in.Leases, domain.LinuxResourceLease{TenantID: "private-tenant", Scope: in.Scope, LeaseID: "private-lease", Value: domain.LinuxResourceValue{Kind: domain.LinuxMarkMask, Family: domain.LinuxAllFamilies, Mask: 0x30}})
	result, err = DiagnoseLinuxRPDB(in)
	if err != nil || result.Status != domain.LinuxRPDBConflict || strings.Contains(fmt.Sprint(result), "private") {
		t.Fatalf("conflict not redacted: %+v %v", result, err)
	}
}
func TestRPDBRejectsInvalidInputsAndLimits(t *testing.T) {
	tests := []func(*domain.LinuxRPDBInput){func(i *domain.LinuxRPDBInput) { i.Table = 254 }, func(i *domain.LinuxRPDBInput) { i.TerminalPriority = i.LookupPriority }, func(i *domain.LinuxRPDBInput) { i.MarkMask = 0 }, func(i *domain.LinuxRPDBInput) { i.MarkValue = 0x101 }, func(i *domain.LinuxRPDBInput) { i.Family = domain.LinuxAllFamilies }, func(i *domain.LinuxRPDBInput) { i.Rules = make([]domain.LinuxRPDBRule, MaxLinuxRPDBRules+1) }}
	for n, change := range tests {
		in := rpdbFixture()
		change(&in)
		result, err := DiagnoseLinuxRPDB(in)
		if err == nil || !reflect.DeepEqual(result, domain.LinuxRPDBResult{}) {
			t.Fatalf("invalid %d: %+v %v", n, result, err)
		}
	}
}
