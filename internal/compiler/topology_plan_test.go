package compiler

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"switchyard/internal/domain"
)

func TestPlanTopologyPathPrefersExistingValidRouteThenShortestStableRoute(t *testing.T) {
	fixture := newTopologyFixture(domain.PathIPv4)
	fixture.addPath("a", "d", "c")
	previous, err := PlanTopologyPath(fixture.request)
	if err != nil {
		t.Fatal(err)
	}
	fixture.addPath("a", "b", "c")
	fixture.request.Previous = &previous.Choice
	retained, err := PlanTopologyPath(fixture.request)
	if err != nil || !retained.Reused || !reflect.DeepEqual(previous.Choice, retained.Choice) {
		t.Fatalf("valid previous route was not retained: %v %+v", err, retained.Choice)
	}
	fixture.request.Previous = nil
	planned, err := PlanTopologyPath(fixture.request)
	if err != nil {
		t.Fatal(err)
	}
	if got := planned.Witness.Trace.Forward.States[1].NodeID; got != "b" {
		t.Fatalf("equal-length routes should choose b by stable node ID, got %s", got)
	}
	for _, direction := range []*TopologyDirection{&fixture.request.Forward, &fixture.request.Return} {
		slices.Reverse(direction.Candidates)
		slices.Reverse(direction.States)
		slices.Reverse(direction.GoalStateIDs)
	}
	slices.Reverse(fixture.request.Links)
	reordered, err := PlanTopologyPath(fixture.request)
	if err != nil || !reflect.DeepEqual(planned, reordered) {
		t.Fatalf("reordering the graph changed the choice or witness: %v", err)
	}
	fixture.addPath("a", "c")
	shorter, err := PlanTopologyPath(fixture.request)
	if err != nil || len(shorter.Choice.Forward) != 1 || len(shorter.Choice.Return) != 1 {
		t.Fatalf("shortest two-way route was not selected: %v %+v", err, shorter.Choice)
	}
	fixture.request.Previous = &previous.Choice
	for i := range fixture.request.Links {
		if fixture.request.Links[i].ID == "a-d" {
			fixture.request.Links[i].Peers[1].Evidence.ExpiresAt = fixture.request.SnapshotTime
		}
	}
	changed, err := PlanTopologyPath(fixture.request)
	if err != nil || changed.Reused || !reflect.DeepEqual(changed.Choice, shorter.Choice) {
		t.Fatalf("expired route was retained or valid replacement missed: %v %+v", err, changed.Choice)
	}
}

func TestPlanTopologyPathRejectsUnprovenAndMergedSources(t *testing.T) {
	tests := []struct {
		name, direction, link, reason string
		alter                         func(*TopologyPathRequest)
	}{
		{"expired reciprocal endpoint", "forward", "b-c", "reciprocal native link evidence", func(r *TopologyPathRequest) {
			r.Links[1].Peers[1].Evidence.ExpiresAt = r.SnapshotTime
		}},
		{"wrong native peer key", "forward", "a-b", "reciprocal native link evidence", func(r *TopologyPathRequest) {
			r.Links[0].Peers[1].PeerKeyDigest = r.Links[1].Peers[1].LocalKeyDigest
		}},
		{"return port hole", "return", "a-b", "whole class", func(r *TopologyPathRequest) {
			r.Return.Candidates[1].Regions[0].Packets.Ports = &domain.PortRange{First: 1, Last: 65535}
		}},
		{"unknown overlapping lookup", "forward", "b-c", "whole class", func(r *TopologyPathRequest) {
			hop := &r.Forward.Candidates[1]
			region := hop.Regions[0]
			region.Selection = domain.ForwardingSelection{StateID: region.Selection.StateID, Kind: domain.ForwardUnknown}
			hop.Regions = append(hop.Regions, region)
		}},
		{"addresses merged on transit", "forward", "a-b", "shared by different roles", func(r *TopologyPathRequest) {
			for i := range r.Classifiers {
				if r.Classifiers[i].Ingress.Scope.NodeID == "b" {
					other := r.Classifiers[i].Sources[0]
					other.SubjectID = "other-device"
					r.Classifiers[i].Sources = append(r.Classifiers[i].Sources, other)
				}
			}
		}},
		{"unproven transit SNAT", "forward", "b-c", "without address translation", func(r *TopologyPathRequest) {
			p := &r.Forward.Candidates[1].Regions[0]
			p.Packets.Source.Last = p.Packets.Source.First
			p.Translation = AddressTranslation{LeaseID: "unowned", Source: netip.MustParseAddr("2001:db8:6::10")}
		}},
		{"allowed destination range hole", "forward", "b-c", "AllowedIPs do not cover the full class", func(r *TopologyPathRequest) {
			r.Links[1].Peers[0].AllowedIPs = []netip.Prefix{netip.PrefixFrom(r.Class.Destination.First, 128)}
		}},
		{"IPv6 MTU too small", "forward", "a-b", "MTU", func(r *TopologyPathRequest) {
			r.PacketLength = 800
			r.Links[0].Peers[1].MTU = 1279
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newTopologyFixture(domain.PathIPv6)
			fixture.addPath("a", "b", "c")
			if _, err := PlanTopologyPath(fixture.request); err != nil {
				t.Fatalf("complete IPv6 fixture: %v", err)
			}
			test.alter(&fixture.request)
			planned, err := PlanTopologyPath(fixture.request)
			var detail *TopologyPathError
			if !errors.As(err, &detail) || detail.Direction != test.direction || detail.LinkID != test.link ||
				!strings.Contains(detail.Reason, test.reason) || len(planned.Choice.Forward) != 0 {
				t.Fatalf("wanted %s %s %q without a plan, got %+v %v", test.direction, test.link, test.reason, planned.Choice, err)
			}
		})
	}
}

func TestPlanTopologyPathRejectsPhysicalLoopsWithDifferentForwardingStates(t *testing.T) {
	fixture := newTopologyFixture(domain.PathIPv4)
	fixture.addPath("a", "b", "d", "b", "c")
	plan, err := PlanTopologyPath(fixture.request)
	var detail *TopologyPathError
	if !errors.As(err, &detail) || detail.Direction != "forward" || detail.LinkID != "b-d" ||
		!strings.Contains(detail.Reason, "revisit a router") || len(plan.Choice.Forward) != 0 {
		t.Fatalf("wanted b-d loop refusal without a plan, got %+v %v", plan.Choice, err)
	}
}

type topologyFixture struct {
	request TopologyPathRequest
}

func newTopologyFixture(family domain.PathAddressFamily) topologyFixture {
	first, last, dest, destLast := "10.0.0.2", "10.0.0.14", "203.0.113.64", "203.0.113.127"
	source := "10.0.0.0/28"
	if family == domain.PathIPv6 {
		first, last, dest, destLast = "2001:db8:1::2", "2001:db8:1::e", "2001:db8:2::", "2001:db8:2::f"
		source = "2001:db8:1::/124"
	}
	class := PacketClass{
		Source:      AddressClass{First: netip.MustParseAddr(first), Last: netip.MustParseAddr(last)},
		Destination: AddressClass{First: netip.MustParseAddr(dest), Last: netip.MustParseAddr(destLast)},
		Protocols:   []uint16{6, 17}, Ports: &domain.PortRange{First: 443, Last: 445},
	}
	return topologyFixture{request: TopologyPathRequest{
		TenantID: "tenant", SubjectID: "device", Family: family, Class: class, IngressSourceRange: netip.MustParsePrefix(source),
		PacketLength: 1280, SnapshotTime: time.Unix(120, 0), Snapshot: topologyFixtureSnapshot("graph"),
	}}
}

func topologyFixtureSnapshot(id string) domain.PathSnapshotRef {
	return domain.PathSnapshotRef{SourceID: id, Version: "1", Digest: fmt.Sprintf("%x", sha256.Sum256([]byte(id)))}
}

func (f *topologyFixture) evidence(id string) TopologyEvidence {
	return TopologyEvidence{Snapshot: topologyFixtureSnapshot(id), ExpiresAt: f.request.SnapshotTime.Add(30 * time.Second)}
}

func (f *topologyFixture) endpoint(node, iface string) TopologyEndpoint {
	return TopologyEndpoint{Scope: domain.NodeRecoveryScope{TenantID: f.request.TenantID, NodeID: node, NamespaceID: "root"}, InterfaceID: iface}
}

func topologyFixtureLinkID(a, b string) string {
	return min(a, b) + "-" + max(a, b)
}

func (f *topologyFixture) addPath(nodes ...string) {
	var links []string
	for i := 1; i < len(nodes); i++ {
		left, right := nodes[i-1], nodes[i]
		id := topologyFixtureLinkID(left, right)
		links = append(links, id)
		if slices.ContainsFunc(f.request.Links, func(link TopologyLink) bool { return link.ID == id }) {
			continue
		}
		a, b := f.endpoint(left, id), f.endpoint(right, id)
		key := func(node string) string { return topologyFixtureSnapshot("wg-" + node).Digest }
		all := []netip.Prefix{f.allAddresses()}
		f.request.Links = append(f.request.Links, TopologyLink{
			ID: id, Kind: domain.PathLinkWireGuard, Family: f.request.Family,
			Peers: [2]TopologyPeer{
				{Local: a, Remote: b, Evidence: f.evidence(id + "-" + left), MTU: 1420, LocalKeyDigest: key(left), PeerKeyDigest: key(right), AllowedIPs: all},
				{Local: b, Remote: a, Evidence: f.evidence(id + "-" + right), MTU: 1420, LocalKeyDigest: key(right), PeerKeyDigest: key(left), AllowedIPs: all},
			},
		})
	}
	f.addDirection(nodes, links, "forward", &f.request.Forward, f.request.Class)
	slices.Reverse(nodes)
	slices.Reverse(links)
	f.addDirection(nodes, links, "return", &f.request.Return, reverseClass(f.request.Class))
}

func (f *topologyFixture) allAddresses() netip.Prefix {
	if f.request.Family == domain.PathIPv6 {
		return netip.MustParsePrefix("::/0")
	}
	return netip.MustParsePrefix("0.0.0.0/0")
}

func (f *topologyFixture) addDirection(nodes, links []string, name string, direction *TopologyDirection, class PacketClass) {
	var previous string
	for i, node := range nodes {
		iface := "ingress"
		if i > 0 {
			iface = links[i-1]
		}
		state := TopologyState{ID: name + "-" + node + "-" + iface, Ingress: f.endpoint(node, iface), RoutingContextID: "main"}
		if !slices.ContainsFunc(direction.States, func(s TopologyState) bool { return s.ID == state.ID }) {
			direction.States = append(direction.States, state)
			if name == "forward" {
				f.request.Classifiers = append(f.request.Classifiers, TopologyClassifier{
					Ingress: state.Ingress, Complete: true, Evidence: f.evidence(state.ID + "-source"),
					Sources: []domain.SourceObservation{{TenantID: f.request.TenantID, NodeID: node, IngressInterfaceID: iface, Family: f.request.Family,
						SubjectID: f.request.SubjectID, SourceID: "source", Status: domain.SourceObservationKnown, Prefix: f.request.IngressSourceRange}},
				})
			}
		}
		if i == 0 {
			direction.StartStateID = state.ID
		} else {
			link := links[i-1]
			edge := domain.ForwardingSelection{StateID: previous, NextStateID: state.ID, RouteID: "route-" + link,
				Kind: domain.ForwardSelected, OutgoingInterfaceID: link, LinkID: link, NextHopID: node}
			direction.Candidates = append(direction.Candidates, TopologyCandidate{Selection: edge, SelectedPrefix: f.allAddresses(),
				Evidence: f.evidence(previous + "-" + node), Regions: []PathSelectionRegion{{Packets: class, Selection: edge}}})
		}
		if i == len(nodes)-1 && !slices.Contains(direction.GoalStateIDs, state.ID) {
			direction.GoalStateIDs = append(direction.GoalStateIDs, state.ID)
		}
		previous = state.ID
	}
}
