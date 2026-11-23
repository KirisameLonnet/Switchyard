package compiler

import (
	"encoding/json"
	"math/rand"
	"reflect"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func pathState(id, node, ingress, route, packet string) domain.ForwardingState {
	return domain.ForwardingState{ID: id, TenantID: "tenant", Family: domain.PathIPv4, NodeID: node, IngressInterfaceID: ingress, RoutingContextID: route, PacketContextID: packet}
}

func selectedHop(from, to string) domain.ForwardingSelection {
	return domain.ForwardingSelection{StateID: from, Kind: domain.ForwardSelected, NextStateID: to, RouteID: "route-" + from, NextHopID: "hop-" + from, OutgoingInterfaceID: "if-" + from, LinkID: "link-" + from}
}

func traceFixture() domain.PathTraceInput {
	ref := domain.PathSnapshotRef{SourceID: "inventory", Version: "revision-1", Digest: strings.Repeat("a", 64)}
	return domain.PathTraceInput{TenantID: "tenant", Family: domain.PathIPv4,
		Forward: domain.DirectionalPathInput{StartStateID: "a", GoalStateID: "c", Snapshot: ref, Complete: true,
			States:     []domain.ForwardingState{pathState("a", "n1", "if-a", "table-1", "p"), pathState("b", "n2", "if-b", "table-1", "p"), pathState("c", "n3", "if-c", "table-1", "p")},
			Selections: []domain.ForwardingSelection{selectedHop("a", "b"), selectedHop("b", "c")}},
		Return: domain.DirectionalPathInput{StartStateID: "r1", GoalStateID: "r3", Snapshot: ref, Complete: true,
			States:     []domain.ForwardingState{pathState("r1", "n3", "if-r1", "table-2", "post-nat"), pathState("r2", "n4", "if-r2", "table-2", "post-nat"), pathState("r3", "n1", "if-r3", "table-2", "post-nat")},
			Selections: []domain.ForwardingSelection{selectedHop("r1", "r2"), selectedHop("r2", "r3")}},
	}
}

func TestPathTraceForwardAndIndependentReturn(t *testing.T) {
	in := traceFixture()
	got, err := TraceForwardingStates(in)
	if err != nil {
		t.Fatal(err)
	}
	if got.TenantID != "tenant" || got.Family != domain.PathIPv4 || got.Forward.Status != domain.PathTraceArrived || got.Return.Status != domain.PathTraceArrived {
		t.Fatalf("unexpected topology result: %#v", got)
	}
	if !reflect.DeepEqual(got.Forward.StateIDs, []string{"a", "b", "c"}) || !reflect.DeepEqual(got.Return.StateIDs, []string{"r1", "r2", "r3"}) {
		t.Fatalf("directional paths: %#v %#v", got.Forward, got.Return)
	}
	if !reflect.DeepEqual(got.Forward.Selections, in.Forward.Selections) || got.Forward.Snapshot != in.Forward.Snapshot || got.Return.Snapshot != in.Return.Snapshot {
		t.Fatalf("route and snapshot provenance missing: %#v", got)
	}
	// Arrival is a graph observation only: these inputs intentionally contain
	// no NAT, AllowedIPs, MTU, capability, or runtime path proof.
}

func TestPathTraceStartAtGoalIsOnlyWaypointArrival(t *testing.T) {
	in := traceFixture()
	// Both directions may name the same node and state at their boundary; no
	// edge or runtime evidence is inferred from this zero-hop topology.
	in.Forward.GoalStateID = "a"
	in.Return.StartStateID = "r3"
	got, err := TraceForwardingStates(in)
	if err != nil || got.Forward.Status != domain.PathTraceArrived || got.Return.Status != domain.PathTraceArrived || len(got.Forward.Selections) != 0 || len(got.Return.Selections) != 0 {
		t.Fatalf("zero-hop waypoint trace: %#v, %v", got, err)
	}
}

func TestPathTraceDistinguishesNoPathUnknownAndAmbiguity(t *testing.T) {
	tests := []struct {
		name    string
		change  func(*domain.PathTraceInput)
		forward domain.PathTraceStatus
		back    domain.PathTraceStatus
		at      string
	}{
		{"forward no next hop in complete snapshot", func(p *domain.PathTraceInput) { p.Forward.Selections = p.Forward.Selections[:1] }, domain.PathTraceNoPath, domain.PathTraceArrived, "b"},
		{"forward absent in incomplete snapshot", func(p *domain.PathTraceInput) {
			p.Forward.Selections = p.Forward.Selections[:1]
			p.Forward.Complete = false
		}, domain.PathTraceUnknown, domain.PathTraceArrived, "b"},
		{"return no path", func(p *domain.PathTraceInput) { p.Return.Selections = nil }, domain.PathTraceArrived, domain.PathTraceNoPath, "c"},
		{"explicit no route incomplete remains unknown", func(p *domain.PathTraceInput) {
			p.Forward.Complete = false
			p.Forward.Selections[0] = domain.ForwardingSelection{StateID: "a", Kind: domain.ForwardNoRoute}
		}, domain.PathTraceUnknown, domain.PathTraceArrived, "a"},
		{"explicit no route complete", func(p *domain.PathTraceInput) {
			p.Forward.Selections[0] = domain.ForwardingSelection{StateID: "a", Kind: domain.ForwardNoRoute}
		}, domain.PathTraceNoPath, domain.PathTraceArrived, "a"},
		{"explicit unknown", func(p *domain.PathTraceInput) {
			p.Forward.Selections[0] = domain.ForwardingSelection{StateID: "a", Kind: domain.ForwardUnknown}
		}, domain.PathTraceUnknown, domain.PathTraceArrived, "a"},
		{"explicit ambiguous", func(p *domain.PathTraceInput) {
			p.Forward.Selections[0] = domain.ForwardingSelection{StateID: "a", Kind: domain.ForwardAmbiguous}
		}, domain.PathTraceAmbiguous, domain.PathTraceArrived, "a"},
		{"two routes are ambiguous", func(p *domain.PathTraceInput) {
			p.Forward.Selections = append(p.Forward.Selections, selectedHop("a", "c"))
		}, domain.PathTraceAmbiguous, domain.PathTraceArrived, "a"},
		{"chosen next state missing is unknown even if complete", func(p *domain.PathTraceInput) { p.Forward.Selections[0].NextStateID = "missing" }, domain.PathTraceUnknown, domain.PathTraceArrived, "missing"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := traceFixture()
			tt.change(&in)
			got, err := TraceForwardingStates(in)
			if err != nil || got.Forward.Status != tt.forward || got.Return.Status != tt.back {
				t.Fatalf("statuses: %#v, %v", got, err)
			}
			if got.Forward.AtStateID != tt.at {
				t.Fatalf("status at %q, want %q", got.Forward.AtStateID, tt.at)
			}
			if tt.forward == domain.PathTraceAmbiguous && len(got.Forward.Selections) != 0 {
				t.Fatal("ambiguous route was silently selected")
			}
		})
	}
}

func TestPathTraceLoopsAreStateScoped(t *testing.T) {
	in := traceFixture()
	in.Forward.Selections[1].NextStateID = "a"
	got, err := TraceForwardingStates(in)
	if err != nil || got.Forward.Status != domain.PathTraceLoop || got.Forward.AtStateID != "a" || !reflect.DeepEqual(got.Forward.StateIDs, []string{"a", "b", "a"}) {
		t.Fatalf("loop: %#v, %v", got, err)
	}
	in = traceFixture()
	in.Return.Selections[0].NextStateID = "r1"
	got, err = TraceForwardingStates(in)
	if err != nil || got.Forward.Status != domain.PathTraceArrived || got.Return.Status != domain.PathTraceLoop {
		t.Fatalf("return self-loop: %#v, %v", got, err)
	}
	in = traceFixture()
	// A node can occur twice without a forwarding-state loop when its ingress,
	// routing context or packet state differs.
	in.Forward.States[1].NodeID = in.Forward.States[0].NodeID
	in.Forward.States = append(in.Forward.States, pathState("unrelated", "n9", "if9", "table9", "p9"))
	in.Forward.Selections = append(in.Forward.Selections, selectedHop("unrelated", "unrelated"))
	got, err = TraceForwardingStates(in)
	if err != nil || got.Forward.Status != domain.PathTraceArrived {
		t.Fatalf("different state or unrelated loop changed path: %#v, %v", got, err)
	}
}

func TestPathTraceInputOrderAndAliasing(t *testing.T) {
	in := traceFixture()
	before, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	want, err := TraceForwardingStates(in)
	if err != nil {
		t.Fatal(err)
	}
	after, err := json.Marshal(in)
	if err != nil || string(before) != string(after) {
		t.Fatal("trace changed caller inputs")
	}
	rng := rand.New(rand.NewSource(11))
	for i := 0; i < 30; i++ {
		other := traceFixture()
		for _, d := range []*domain.DirectionalPathInput{&other.Forward, &other.Return} {
			rng.Shuffle(len(d.States), func(i, j int) { d.States[i], d.States[j] = d.States[j], d.States[i] })
			rng.Shuffle(len(d.Selections), func(i, j int) { d.Selections[i], d.Selections[j] = d.Selections[j], d.Selections[i] })
		}
		got, err := TraceForwardingStates(other)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("input ordering changed trace: %#v, %v", got, err)
		}
	}
	want.Forward.Selections[0].RouteID = "mutated"
	want.Forward.StateIDs[0] = "mutated"
	if in.Forward.Selections[0].RouteID == "mutated" || in.Forward.States[0].ID == "mutated" {
		t.Fatal("trace aliases caller input")
	}
}

func TestPathTraceRejectsMalformedAndOutOfScopeInputs(t *testing.T) {
	tests := []struct {
		name   string
		change func(*domain.PathTraceInput)
	}{
		{"empty tenant", func(p *domain.PathTraceInput) { p.TenantID = " " }},
		{"unknown family", func(p *domain.PathTraceInput) { p.Family = "other" }},
		{"cross tenant", func(p *domain.PathTraceInput) { p.Forward.States[1].TenantID = "other" }},
		{"mixed family", func(p *domain.PathTraceInput) { p.Forward.States[1].Family = domain.PathIPv6 }},
		{"missing node", func(p *domain.PathTraceInput) { p.Forward.States[1].NodeID = "" }},
		{"missing ingress", func(p *domain.PathTraceInput) { p.Forward.States[1].IngressInterfaceID = "" }},
		{"missing routing context", func(p *domain.PathTraceInput) { p.Forward.States[1].RoutingContextID = "" }},
		{"missing packet context", func(p *domain.PathTraceInput) { p.Forward.States[1].PacketContextID = "" }},
		{"duplicate state ID", func(p *domain.PathTraceInput) { p.Forward.States[1].ID = "a" }},
		{"duplicate semantic context", func(p *domain.PathTraceInput) {
			p.Forward.States[1] = p.Forward.States[0]
			p.Forward.States[1].ID = "other"
		}},
		{"missing start", func(p *domain.PathTraceInput) { p.Forward.StartStateID = "missing" }},
		{"missing goal", func(p *domain.PathTraceInput) { p.Return.GoalStateID = "missing" }},
		{"return goal at other node", func(p *domain.PathTraceInput) { p.Return.States[2].NodeID = "other" }},
		{"return start at other node", func(p *domain.PathTraceInput) { p.Return.States[0].NodeID = "other" }},
		{"missing selection source", func(p *domain.PathTraceInput) { p.Forward.Selections[0].StateID = "missing" }},
		{"unknown choice kind", func(p *domain.PathTraceInput) { p.Forward.Selections[0].Kind = "other" }},
		{"incomplete edge provenance", func(p *domain.PathTraceInput) { p.Forward.Selections[0].LinkID = "" }},
		{"unknown choice with destination", func(p *domain.PathTraceInput) { p.Forward.Selections[0].Kind = domain.ForwardUnknown }},
		{"missing snapshot source", func(p *domain.PathTraceInput) { p.Forward.Snapshot.SourceID = "" }},
		{"missing snapshot version", func(p *domain.PathTraceInput) { p.Forward.Snapshot.Version = "" }},
		{"invalid snapshot digest", func(p *domain.PathTraceInput) { p.Return.Snapshot.Digest = strings.Repeat("G", 64) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := traceFixture()
			tt.change(&in)
			got, err := TraceForwardingStates(in)
			if err == nil || !reflect.DeepEqual(got, domain.PathTraceResult{}) {
				t.Fatalf("invalid input returned partial result: %#v, %v", got, err)
			}
		})
	}
}

func TestPathTraceCombinedWorkLimits(t *testing.T) {
	in := traceFixture()
	in.Forward.States = make([]domain.ForwardingState, MaxPathTraceStates)
	if got, err := TraceForwardingStates(in); err == nil || !strings.Contains(err.Error(), "work limits") || !reflect.DeepEqual(got, domain.PathTraceResult{}) {
		t.Fatalf("combined state limit: %#v, %v", got, err)
	}
	in = traceFixture()
	in.Return.Selections = make([]domain.ForwardingSelection, MaxPathTraceSelections)
	if got, err := TraceForwardingStates(in); err == nil || !strings.Contains(err.Error(), "work limits") || !reflect.DeepEqual(got, domain.PathTraceResult{}) {
		t.Fatalf("combined selection limit: %#v, %v", got, err)
	}
}
