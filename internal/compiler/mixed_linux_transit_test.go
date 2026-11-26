package compiler

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func TestMixedLinuxTransitReturnProjectsDistinctLiveHop(t *testing.T) {
	snapshots := linuxTransitSnapshots(t, "table-254", true, true)
	raw, hash, err := CompileArtifact("tenant", MixedRouteReleaseCompilerV2, snapshots)
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(snapshots)
	repeated, newHash, err := CompileArtifact("tenant", MixedRouteReleaseCompilerV2, snapshots)
	if err != nil || hash != newHash || !bytes.Equal(raw, repeated) {
		t.Fatalf("transit plan is not deterministic: %v", err)
	}
	linux := StagedRouteScope{RouteScope{"n1", "ns"}, RoutePlatformLinux}
	opnsense := StagedRouteScope{RouteScope{"n2", "pf"}, RoutePlatformOPNsense}
	projected, err := ProjectStagedRouteNodeArtifact(raw, "tenant", linux, hash)
	if err != nil {
		t.Fatal(err)
	}
	artifact, linuxStage, err := VerifyStagedRouteNodeArtifact(projected, "tenant", linux, domain.PrepareReturn, hash)
	if err != nil || artifact.Linux == nil || artifact.Linux.Return == nil {
		t.Fatalf("native stage did not carry the intended Linux proof: %v", err)
	}
	proof := artifact.Linux.Return
	if proof.Table != 254 || proof.TransitContext != "table-254" || len(proof.Prefixes) != 1 || len(proof.Transit) != 1 ||
		proof.Prefixes[0].String() != "192.0.2.0/24" {
		t.Fatal("the foreign transit proof replaced unrelated local return coverage")
	}
	hop := proof.Transit[0]
	if hop.State.ID != "r-linux" || hop.State.IngressInterfaceID != "pf-link" || hop.Selection.OutgoingInterfaceID != "lan-out" ||
		hop.Selection.NextStateID != "r3" || hop.Peer.NodeID != "pf-origin" ||
		hop.Packet.Source.String() != "2001:db8:20::3" || hop.Packet.Destination.String() != "2001:db8:10::2" ||
		hop.Prefix.String() != "2001:db8:10::/64" || hop.Gateway.String() != "2001:db8:30::2" || hop.ConnectedPrefix.String() != "2001:db8:30::/64" {
		t.Fatalf("the scoped transit packet and route were lost: %+v", hop)
	}
	other, err := ProjectStagedRouteNodeArtifact(raw, "tenant", opnsense, hash)
	if err != nil {
		t.Fatal(err)
	}
	pfArtifact, pfStage, err := VerifyStagedRouteNodeArtifact(other, "tenant", opnsense, domain.PrepareReturn, hash)
	if err != nil || !slices.ContainsFunc(pfStage.Prerequisites, func(step StagedRouteStep) bool {
		return step.Scope == linuxStage.Local.Scope && step.Step.ID == linuxStage.Local.Step.ID
	}) {
		t.Fatal("PF did not require the exact Linux stage providing the reply lookup")
	}
	hopBytes, err := json.Marshal(hop)
	if err != nil || !slices.Equal(pfArtifact.OPNsense.LinuxTransitReturns,
		[]OPNsenseLinuxTransitReturn{{linux.RouteScope, hop.RuleUUID, transitFixtureDigest(hopBytes)}}) {
		t.Fatal("PF did not bind the exact individual Linux transit proof")
	}
	if bytes.Contains(other, []byte(hop.Gateway.String())) {
		t.Fatal("scoped PF projection disclosed the neighboring Linux next hop")
	}
	t.Logf("mixed PlanHash %s projected one selected Linux transit reply and bound its digest to the OPNsense consumer", hash)
	conflicted := *artifact.Linux
	conflicted.Program.ManagedSources = append(slices.Clone(conflicted.Program.ManagedSources), domain.LinuxForwardBlock{
		SubjectID: "return-packet-collision", Interface: hop.State.IngressInterfaceID,
		Source: netip.PrefixFrom(hop.Packet.Source, hop.Packet.Source.BitLen()),
	})
	if conflicted.validReturn("tenant", artifact.Steps) {
		t.Fatal("a packet covered by managed Linux classification was treated as an unmarked reply")
	}

	artifact.Linux.Return.Transit[0].Gateway = netip.MustParseAddr("2001:db8:30::3")
	changed, err := json.Marshal(artifact)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyStagedRouteNodeArtifact(changed, "tenant", linux, domain.PrepareReturn, hash); err == nil {
		t.Fatal("a different native gateway inherited the authorized PlanHash")
	}

	var forged mixedRouteCompilationV2
	if err := json.Unmarshal(raw, &forged); err != nil {
		t.Fatal(err)
	}
	forged.OPNsense[0].LinuxTransitReturns = nil
	bound, forgedHash := rebindLinuxTransitFixture(t, forged)
	if _, err := ProjectStagedRouteNodeArtifact(bound, "tenant", linux, forgedHash); err == nil {
		t.Fatal("a release lost an individual PF flow reference despite retaining the Linux proof")
	}
	if err := json.Unmarshal(raw, &forged); err != nil {
		t.Fatal(err)
	}
	forged.Linux[0].Return.Transit[0].RuleUUID = "other-consumer-flow"
	bound, forgedHash = rebindLinuxTransitFixture(t, forged)
	if _, err := ProjectStagedRouteNodeArtifact(bound, "tenant", linux, forgedHash); err == nil {
		t.Fatal("a transit proof for a different consumer flow survived full verification")
	}
	forged.Linux[0].Return.Transit = nil
	forged.Linux[0].Return.TransitContext = ""
	bound, forgedHash = rebindLinuxTransitFixture(t, forged)
	if _, err := ProjectStagedRouteNodeArtifact(bound, "tenant", linux, forgedHash); err == nil {
		t.Fatal("a local-only proof satisfied a foreign PrepareReturn dependency")
	}
}

func TestMixedLinuxTransitReturnRequiresKnownScopedNonterminalHop(t *testing.T) {
	for _, test := range []struct {
		name, context, reason string
		nonterminal           bool
	}{
		{"terminal", "table-254", "requires a selected Linux outgoing return hop", false},
		{"unknown-context", "table-91", "does not prove the scoped native IP route", true},
		{"not-advertised", "", "does not cover transit", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := linuxTransitSnapshots(t, test.context, test.nonterminal, false)
			raw, hash, err := CompileArtifact("tenant", MixedRouteReleaseCompilerV2, input)
			if err == nil || !strings.Contains(err.Error(), test.reason) || raw != nil || hash != "" {
				t.Fatalf("unproven native transit produced a plan: %v", err)
			}
		})
	}
}

func linuxTransitSnapshots(t *testing.T, contextID string, nonterminal, gateway bool) []domain.Snapshot {
	t.Helper()
	capability := linuxReturnCapability{Table: 254, DirectRoutes: []linuxDirectRoute{{"ingress", netip.MustParsePrefix("192.0.2.0/24")}},
		TransitContext: contextID}
	snapshots := mixedLinuxReturnSnapshots(t, true, &capability)
	if !nonterminal {
		return snapshots
	}
	encode := func(value any) []byte {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for i := range snapshots {
		snapshot := &snapshots[i]
		if snapshot.Kind != domain.SnapshotInventory {
			continue
		}
		var outer mixedObservation
		var pf opnsenseInventory
		if json.Unmarshal(snapshot.Content, &outer) != nil || json.Unmarshal(outer.OPNsense, &pf) != nil {
			t.Fatal("invalid fixture for selected transit hop")
		}
		witness := &pf.Witnesses[0]
		witness.Path.Trace.Forward.States[0].NodeID = "pf-origin"
		direction := &witness.Path.Trace.Return
		direction.States[2].NodeID = "pf-origin"
		peer := direction.States[2]
		linux := peer
		linux.ID, linux.NodeID, linux.IngressInterfaceID, linux.RoutingContextID = "r-linux", "n1", "pf-link", "table-254"
		direction.States[2] = linux
		direction.States = append(direction.States, peer)
		direction.Selections[1].NextStateID = linux.ID
		witness.Path.ReturnHops[1].Selection = direction.Selections[1]
		witness.Path.ReturnHops[1].ReceivingInterfaceID = linux.IngressInterfaceID
		witness.Regions.Return[1].Selection = direction.Selections[1]
		edge := selectedHop(linux.ID, peer.ID)
		edge.OutgoingInterfaceID = "lan-out"
		direction.Selections = append(direction.Selections, edge)
		prefix := netip.MustParsePrefix("2001:db8:10::/64")
		hop := domain.PathHopObservation{Selection: edge, ReceivingInterfaceID: peer.IngressInterfaceID,
			Link: domain.PathLinkIP, SelectedPrefix: prefix, ConnectedPrefix: prefix, OutgoingMTU: 1500, IncomingMTU: 1500}
		if gateway {
			hop.Gateway, hop.ConnectedPrefix = netip.MustParseAddr("2001:db8:30::2"), netip.MustParsePrefix("2001:db8:30::/64")
		}
		witness.Path.ReturnHops = append(witness.Path.ReturnHops, hop)
		witness.Regions.Return = append(witness.Regions.Return, PathSelectionRegion{Selection: edge, Packets: witness.Regions.Return[1].Packets})
		outer.OPNsense = []byte(strings.NewReplacer(`"First":`, `"first":`, `"Last":`, `"last":`).Replace(string(encode(pf))))
		snapshot.Content = encode(outer)
		snapshot.Digest = transitFixtureDigest(snapshot.Content)
	}
	return snapshots
}

func rebindLinuxTransitFixture(t *testing.T, artifact mixedRouteCompilationV2) ([]byte, string) {
	t.Helper()
	digest := func(plan any) string {
		t.Helper()
		raw, err := json.Marshal(plan)
		if err != nil {
			t.Fatal(err)
		}
		return transitFixtureDigest(raw)
	}
	linux, pf := artifact.Linux[0], artifact.OPNsense[0]
	for i := range artifact.Steps {
		step := &artifact.Steps[i]
		switch step.NodeID {
		case linux.Program.NodeID:
			step.ArtifactDigest = digest(linux)
		case pf.Native.NodeID:
			step.ArtifactDigest = digest(pf)
		}
	}
	ir, err := json.Marshal(artifact.IR)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := BindNativePlan("tenant", artifact.Inputs, ir, artifact.Steps)
	if err != nil {
		t.Fatal(err)
	}
	artifact.PlanHash, artifact.Steps = plan.Hash, plan.Steps
	bound, err := json.Marshal(artifact)
	if err != nil {
		t.Fatal(err)
	}
	return bound, plan.Hash
}

func transitFixtureDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
