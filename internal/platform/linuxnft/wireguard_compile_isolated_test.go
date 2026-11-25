//go:build linux && switchyard_isolated_test

package linuxnft

import (
	"encoding/json"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func compileNativeWireGuardFixture(t *testing.T, observed domain.LinuxRoutedProgram, tenant, nativeDigest string,
	candidates []domain.LinuxRouteSelection,
) domain.LinuxRoutedProgram {
	t.Helper()
	scope := map[string]any{"nodeId": observed.NodeID, "namespaceId": observed.NamespaceID, "ownerTenant": tenant,
		"nftVersion": observed.NFTVersion, "prerouting": observed.Prerouting, "forwarding": observed.Forwarding}
	var egresses []map[string]any
	witnesses := make([]map[string]any, 0, len(observed.Routes))
	ingresses := make([]map[string]any, 0, len(observed.ManagedSources))
	for _, source := range observed.ManagedSources {
		ingresses = append(ingresses, map[string]any{"tenantId": tenant, "subjectId": source.SubjectID,
			"nodeId": observed.NodeID, "namespaceId": observed.NamespaceID, "interface": source.Interface, "sources": []netip.Prefix{source.Source}})
	}
	action := map[string]any{"kind": "route", "egress": "wireguard"}
	if candidates == nil {
		candidates = observed.Routes
	} else {
		action["alternatives"] = []string{"standby"}
	}
	var destinations []string
	inventorySchema, capabilitySchema, version := compiler.LinuxWireGuardInventorySchema, compiler.LinuxWireGuardCapabilitiesSchema, compiler.LinuxWireGuardReleaseCompiler
	for _, selection := range candidates {
		tunnel := selection.WireGuard
		family := domain.PathIPv4
		if selection.Source.Is6() {
			family = domain.PathIPv6
		}
		source := netip.PrefixFrom(selection.Source, selection.Source.BitLen())
		dest := netip.PrefixFrom(selection.Destination, selection.Destination.BitLen())
		if selection.WireGuardPrefix.IsValid() {
			inventorySchema, capabilitySchema, version = compiler.LinuxWireGuardRangeInventorySchema, compiler.LinuxWireGuardRangeCapabilitiesSchema, compiler.LinuxWireGuardRangeReleaseCompiler
			scope["wireGuardIntervals"] = true
			for _, managed := range observed.ManagedSources {
				if managed.SubjectID == selection.SubjectID && managed.Interface == selection.Ingress && managed.Source.Contains(selection.Source) {
					source = managed.Source
					break
				}
			}
			dest = selection.WireGuardPrefix
		}
		state := "available"
		for _, skipped := range observed.UnavailableEgresses {
			if skipped.EgressID == selection.EgressID && skipped.Family == family {
				state = "unavailable"
				break
			}
		}
		egresses = append(egresses, map[string]any{"id": selection.EgressID, "leaseId": selection.EgressLeaseID,
			"interface": selection.Egress, "routingContextId": "rpdb", "family": family, "wireGuard": tunnel, "state": state,
			"mark": selection.Mark, "mask": selection.Mask, "table": selection.Table,
			"lookupPriority": selection.LookupPriority, "terminalPriority": selection.TerminalPriority})
		for _, selected := range observed.Routes {
			if selected.EgressID == selection.EgressID && selected.Source == selection.Source {
				witnesses = append(witnesses, nativeWireGuardWitness(tenant, nativeDigest, observed, selection, family, source, dest))
				break
			}
		}
		value := selection.Destination.String()
		if selection.DestinationLast.IsValid() {
			value = dest.String()
		}
		if !slices.Contains(destinations, value) {
			destinations = append(destinations, value)
		}
	}
	scope["egresses"] = egresses
	inputs := []struct {
		name string
		body any
	}{
		{"intent", map[string]any{"schemaVersion": "switchyard.intent.v1", "tenantId": tenant,
			"defaultAction": map[string]any{"kind": "block"}, "addressGroups": []string{},
			"rules": []map[string]any{{
				"id": "udp-route", "order": 10,
				"match":  map[string]any{"destinations": destinations, "protocols": []int{17}, "destinationPorts": []map[string]int{{"first": 4443, "last": 4443}}},
				"action": action,
			}},
		}},
		{"inventory", map[string]any{"schemaVersion": inventorySchema, "complete": true, "ingress": ingresses, "witnesses": witnesses}},
		{"capabilities", map[string]any{"schemaVersion": capabilitySchema, "nodes": []map[string]any{scope}}},
		{"rule-sources", map[string]any{"schemaVersion": "switchyard.compile-rule-sources.v1", "tenantId": tenant, "sources": []string{}}},
	}
	args := []string{"compile", "--tenant", tenant, "--compiler-version", version}
	dir := t.TempDir()
	frozen := make(map[string][]byte, len(inputs))
	for _, input := range inputs {
		name := filepath.Join(dir, input.name+".json")
		raw, err := json.Marshal(input.body)
		if err != nil || os.WriteFile(name, raw, 0600) != nil {
			t.Fatalf("write native compiler input %s: %v", input.name, err)
		}
		frozen[input.name] = raw
		args = append(args, "--"+input.name, name, "--"+input.name+"-version", "native-wireguard")
	}
	raw, err := exec.CommandContext(t.Context(), "/mnt/switchyard/switchyard", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("compile native WireGuard inputs through the shipped CLI: %v %s", err, raw)
	}
	var release struct {
		PlanHash string `json:"planHash"`
	}
	if json.Unmarshal(raw, &release) != nil || release.PlanHash == "" {
		t.Fatal("missing PlanHash for real WireGuard inputs")
	}
	plan, err := compiler.VerifyLinuxHostArtifact(raw, tenant, observed.NodeID, observed.NamespaceID, release.PlanHash)
	if err != nil || !reflect.DeepEqual(observed, plan.Plan.Program) {
		t.Fatalf("compiled and verified plan did not preserve the native route binding: %v", err)
	}
	t.Logf("shipped compile and node scope verification reproduced the actual WireGuard program at PlanHash %s", release.PlanHash)
	if _, err := os.Stat("/mnt/switchyard/export-inputs"); err == nil {
		raw, err := json.Marshal(frozen)
		if err != nil || os.WriteFile("/run/wg-frozen-inputs.json", raw, 0600) != nil {
			t.Fatal("write fixture input envelope")
		}
	}
	return plan.Plan.Program
}

func nativeWireGuardWitness(tenant, nativeDigest string, p domain.LinuxRoutedProgram, route domain.LinuxRouteSelection, family domain.PathAddressFamily,
	source, destination netip.Prefix) map[string]any {
	tunnel := route.WireGuard
	state := func(id, node, device, packet string) domain.ForwardingState {
		return domain.ForwardingState{ID: id, NodeID: node, TenantID: tenant, Family: family,
			IngressInterfaceID: device, PacketContextID: packet, RoutingContextID: "rpdb"}
	}
	direction := func(from, to domain.ForwardingState, local, remote domain.LinuxWireGuardPeer, src, dst netip.Prefix, forward bool) (
		domain.DirectionalPathInput, []domain.PathHopObservation, []map[string]any) {
		selected := domain.ForwardingSelection{StateID: from.ID, NextStateID: to.ID, Kind: domain.ForwardSelected,
			RouteID: "native-" + from.ID, NextHopID: "peer-" + from.ID, OutgoingInterfaceID: local.Interface, LinkID: "verified-tunnel"}
		trace := domain.DirectionalPathInput{StartStateID: from.ID, GoalStateID: to.ID, Complete: true,
			Snapshot: domain.PathSnapshotRef{SourceID: "native-wireguard", Version: "observed", Digest: nativeDigest},
			States:   []domain.ForwardingState{from, to}, Selections: []domain.ForwardingSelection{selected}}
		hops := []domain.PathHopObservation{{Selection: selected, Link: domain.PathLinkWireGuard,
			ReceivingInterfaceID: remote.Interface, SelectedPrefix: dst, OutgoingMTU: local.MTU, IncomingMTU: remote.MTU,
			PeerOutboundAllowed: local.AllowedIPs, PeerInboundAllowed: remote.AllowedIPs}}
		packets := map[string]any{"source": map[string]netip.Addr{"first": src.Addr(), "last": domain.LastPrefixAddress(src)},
			"destination": map[string]netip.Addr{"first": dst.Addr(), "last": domain.LastPrefixAddress(dst)}, "protocols": []int{17}}
		if forward {
			packets["destinationPorts"] = map[string]int{"first": 4443, "last": 4443}
		} else {
			packets["destinationPorts"] = map[string]int{"first": 0, "last": 65535}
		}
		return trace, hops, []map[string]any{{"selection": selected, "packets": packets}}
	}
	remoteNode := "remote-node"
	if route.EgressID == "standby" {
		remoteNode = "standby-node"
	}
	f, fHops, fRegions := direction(state("local-out", p.NodeID, route.Ingress, "out"), state("peer-in", remoteNode, tunnel.Remote.Interface, "out"),
		tunnel.Local, tunnel.Remote, source, destination, true)
	r, rHops, rRegions := direction(state("peer-out", remoteNode, "reply-device", "reply"), state("local-in", p.NodeID, tunnel.Local.Interface, "reply"),
		tunnel.Remote, tunnel.Local, destination, source, false)
	path := domain.PathWitnessInput{Trace: domain.PathTraceInput{TenantID: tenant, Family: family, Forward: f, Return: r},
		ForwardHops: fHops, ReturnHops: rHops, IngressSourceRange: source, PacketContexts: []domain.PathPacketContext{
			{ID: "out", Source: source.Addr(), Destination: destination.Addr(), Length: route.MaxPacketBytes},
			{ID: "reply", Source: destination.Addr(), Destination: source.Addr(), Length: route.MaxPacketBytes},
		}}
	record := map[string]any{"subjectId": route.SubjectID, "egressId": route.EgressID, "namespaceId": p.NamespaceID,
		"path": path, "regions": map[string]any{"forward": fRegions, "return": rRegions}}
	if route.SourceLast.IsValid() {
		record["sources"] = map[string]netip.Addr{"first": route.Source, "last": route.SourceLast}
	}
	if route.DestinationLast.IsValid() {
		record["destinations"] = map[string]netip.Addr{"first": route.Destination, "last": route.DestinationLast}
	}
	return record
}
