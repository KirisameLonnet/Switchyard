//go:build switchyard_isolated_test && linux

package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

const mixedNativeEgress = "chosen-exit"

type mixedNativeFamily struct {
	family              domain.PathAddressFamily
	source, destination string
	lan, transit, exit  string
	linuxLAN, linuxPF   string
	pfLinux, pfExit     string
	defaultRoute        string
}

var mixedNativeFamilies = []mixedNativeFamily{
	{domain.PathIPv4, "192.0.2.2", "203.0.113.80", "192.0.2.0/24", "198.51.100.0/30", "203.0.113.64/28",
		"192.0.2.1", "198.51.100.1", "198.51.100.2", "203.0.113.65", "0.0.0.0/0"},
	{domain.PathIPv6, "2001:db8:1::2", "2001:db8:80::1", "2001:db8:1::/64", "2001:db8:2::/64", "2001:db8:300::/64",
		"2001:db8:1::1", "2001:db8:2::1", "2001:db8:2::2", "2001:db8:300::65", "::/0"},
}

func mixedNativeSnapshots(t *testing.T, ctx context.Context, dir string, config serveConfig, intent, authority *clientv3.Client,
	serverPEM []byte, machines serveTestMachineCertificates, signers mixedReleaseSigners,
) []domain.Snapshot {
	t.Helper()
	var linuxCaps json.RawMessage
	if err := readAuthorizeInput("/tmp/mixed-linux-capabilities.json", &linuxCaps, 64<<10); err != nil {
		t.Fatalf("native Linux capability snapshot unavailable: %v", err)
	}
	serveTestNodeACL(t, ctx, authority, "recovery", config.Recovery.HeadKey,
		config.Recovery.HeadKey+"/epochs/"+base64.RawURLEncoding.EncodeToString([]byte(config.Recovery.Epoch)))
	serveTestNodeACL(t, ctx, intent, "intent", config.ETCD.Root+"/authority/writer-head")
	stageMixedPFClient(t, dir, config, serverPEM, machines, signers)
	reverse := os.Getenv("SWITCHYARD_MIXED_NATIVE_FAULT") == "linux-confirmed"
	var linuxPaths, pfPaths, pfBindings, rules []map[string]any
	var attachments []domain.PathWitnessInput
	var prefixes []string
	for i, fam := range mixedNativeFamilies {
		gatewayPrefix := fam.exit
		if reverse {
			if fam.family == domain.PathIPv4 {
				fam.transit = "198.51.100.0/29"
			}
			gatewayPrefix = fam.transit
		}
		var observation struct {
			Fixture string                      `json:"switchyardFixture"`
			Family  domain.PathAddressFamily    `json:"family"`
			Result  domain.OPNsenseRuleEvidence `json:"result"`
		}
		file := filepath.Join("/tmp", fmt.Sprintf("mixed-pf-%s.json", fam.family))
		waitServeTestWithin(t, ctx, nil, 105*time.Second, "native OPNsense "+string(fam.family)+" PF observation", func() bool {
			return readAuthorizeInput(file, &observation, 64<<10) == nil
		})
		evidence := observation.Result
		if observation.Fixture != "mixed-pf-observation" || observation.Family != fam.family || !evidence.Valid() ||
			evidence.Rule.Source.String() != fam.source || evidence.Rule.Destination.String() != fam.destination ||
			evidence.Rule.Protocol != "tcp" || evidence.Rule.DestinationPort != 18081 || evidence.Rule.Device != "vtnet0" ||
			evidence.Rule.TargetGateway.Device != "vtnet1" || !netip.MustParsePrefix(gatewayPrefix).Contains(evidence.Rule.TargetGateway.NextHop) {
			t.Fatalf("unexpected PF evidence for %s: %+v", fam.family, evidence.Rule)
		}
		if reverse {
			linuxPaths = append(linuxPaths, mixedReverseWitness(fam, evidence, false))
			pfPaths = append(pfPaths, mixedReverseWitness(fam, evidence, true))
			attachments = append(attachments, mixedReverseAttachment(fam, evidence))
		} else {
			linuxPaths = append(linuxPaths, mixedNativeWitness(fam, evidence, false))
			pfPaths = append(pfPaths, mixedNativeWitness(fam, evidence, true))
		}
		pfBindings = append(pfBindings, map[string]any{"subjectId": "managed", "candidates": []map[string]any{{"egressId": mixedNativeEgress, "evidence": evidence}}})
		source := netip.MustParseAddr(fam.source)
		prefixes = append(prefixes, netip.PrefixFrom(source, source.BitLen()).String())
		rules = append(rules, map[string]any{
			"id": "mixed-" + string(fam.family), "order": 10 + i,
			"match": map[string]any{"sources": []string{prefixes[i]}, "destinations": []string{fam.destination},
				"protocols": []uint16{6}, "destinationPorts": []map[string]int{{"first": 18081, "last": 18081}}},
			"action": map[string]string{"kind": "route", "egress": mixedNativeEgress},
		})
	}
	if reverse {
		var caps map[string]any
		if err := json.Unmarshal(linuxCaps, &caps); err != nil {
			t.Fatal(err)
		}
		node := caps["nodes"].([]any)[0].(map[string]any)
		node["return"].(map[string]any)["attachments"] = attachments
		linuxCaps = json.RawMessage(testJSON(t, caps))
	}
	ingress := func(scope domain.NodeRecoveryScope, iface string) []map[string]any {
		return []map[string]any{{"tenantId": scope.TenantID, "subjectId": "managed", "nodeId": scope.NodeID,
			"namespaceId": scope.NamespaceID, "interface": iface, "sources": prefixes}}
	}
	linuxInventory := map[string]any{"schemaVersion": "switchyard.compile-host-inventory.v2", "complete": true,
		"ingress": ingress(mixedLinuxScope, "lan"), "witnesses": linuxPaths}
	pfInventory := map[string]any{"schemaVersion": compiler.OPNsenseRouteInventorySchema, "complete": true,
		"ingress": ingress(mixedPFScope, "vtnet0"), "witnesses": pfPaths}
	pfCaps := map[string]any{"schemaVersion": compiler.OPNsenseRouteCapabilitiesSchema, "nodes": []map[string]any{{
		"nodeId": mixedPFScope.NodeID, "namespaceId": mixedPFScope.NamespaceID, "ownerTenant": mixedPFScope.TenantID, "rules": pfBindings,
	}}}
	snapshot := func(kind domain.SnapshotKind, value any) domain.Snapshot {
		raw := []byte(testJSON(t, value))
		return domain.Snapshot{Kind: kind, Version: "mixed-native-first", Digest: serveTestDigest(raw), Content: raw}
	}
	return []domain.Snapshot{
		snapshot(domain.SnapshotIntent, map[string]any{"schemaVersion": "switchyard.intent.v1", "tenantId": mixedLinuxScope.TenantID,
			"defaultAction": map[string]string{"kind": "block"}, "addressGroups": []string{}, "rules": rules}),
		snapshot(domain.SnapshotInventory, map[string]any{"schemaVersion": compiler.MixedRouteInventorySchemaV2, "linux": linuxInventory, "opnsense": pfInventory}),
		snapshot(domain.SnapshotCapabilities, map[string]any{"schemaVersion": compiler.MixedRouteCapabilitiesSchemaV2, "linux": linuxCaps, "opnsense": pfCaps}),
		snapshot(domain.SnapshotSources, map[string]any{"schemaVersion": "switchyard.compile-rule-sources.v1", "tenantId": mixedLinuxScope.TenantID, "sources": []string{}}),
	}
}

type mixedNativeHop struct {
	outgoing, link, prefix, connected, gateway string
}

type mixedNativeState struct {
	node, incoming, routing string
}

func mixedNativeWitness(fam mixedNativeFamily, observed domain.OPNsenseRuleEvidence, forPF bool) map[string]any {
	source, destination := netip.MustParseAddr(fam.source), netip.MustParseAddr(fam.destination)
	client := mixedNativeState{"client", "lan-peer", "main"}
	linux := mixedNativeState{mixedLinuxScope.NodeID, "lan", "table-101"}
	pf := mixedNativeState{mixedPFScope.NodeID, "vtnet0", "fib-0"}
	exit := mixedNativeState{"exit", "exit-lan", "main"}
	replyLinux := mixedNativeState{mixedLinuxScope.NodeID, "chosen", "table-254"}
	replyPF := mixedNativeState{mixedPFScope.NodeID, "vtnet1", "fib-0"}
	forwardStates := []mixedNativeState{linux, pf, exit}
	returnStates := []mixedNativeState{exit, replyPF, replyLinux}
	forwardLinks := []mixedNativeHop{
		{"chosen", "transit-link", fam.defaultRoute, fam.transit, fam.pfLinux},
		{"vtnet1", "exit-link", netip.PrefixFrom(destination, destination.BitLen()).String(), fam.exit, observed.Rule.TargetGateway.NextHop.String()},
	}
	returnLinks := []mixedNativeHop{
		{"exit-lan", "exit-link", fam.lan, fam.exit, fam.pfExit},
		{"vtnet0", "transit-link", fam.lan, fam.transit, fam.linuxPF},
	}
	scope := mixedLinuxScope
	if forPF {
		scope = mixedPFScope
		forwardStates = append([]mixedNativeState{client}, forwardStates...)
		forwardLinks = append([]mixedNativeHop{{"lan-peer", "lan-link", fam.defaultRoute, fam.lan, fam.linuxLAN}}, forwardLinks...)
		returnStates = append(returnStates, client)
		returnLinks = append(returnLinks, mixedNativeHop{"lan", "lan-link", fam.lan, fam.lan, ""})
	}
	forward, forwardHops, forwardRegions := mixedNativeDirection(fam.family, "forward", forwardStates, forwardLinks, observed.PFRulesDigest, source, destination, 18081, 18081)
	reply, returnHops, returnRegions := mixedNativeDirection(fam.family, "return", returnStates, returnLinks, observed.PFRulesDigest, destination, source, 0, 65535)
	witness := map[string]any{"subjectId": "managed", "egressId": mixedNativeEgress, "namespaceId": scope.NamespaceID,
		"path": domain.PathWitnessInput{Trace: domain.PathTraceInput{TenantID: scope.TenantID, Family: fam.family, Forward: forward, Return: reply},
			PacketContexts: []domain.PathPacketContext{{ID: "forward", Source: source, Destination: destination, Length: 1500},
				{ID: "return", Source: destination, Destination: source, Length: 1500}},
			ForwardHops: forwardHops, ReturnHops: returnHops, IngressSourceRange: netip.PrefixFrom(source, source.BitLen())},
		"regions": map[string]any{"forward": forwardRegions, "return": returnRegions}}
	if forPF {
		witness["nodeId"] = scope.NodeID
	}
	return witness
}

func mixedNativeDirection(family domain.PathAddressFamily, direction string, states []mixedNativeState, links []mixedNativeHop,
	digest string, source, destination netip.Addr, firstPort, lastPort int,
) (domain.DirectionalPathInput, []domain.PathHopObservation, []map[string]any) {
	path := domain.DirectionalPathInput{Complete: true,
		Snapshot: domain.PathSnapshotRef{SourceID: "mixed-lab-" + direction, Version: "native-initial", Digest: digest}}
	for _, state := range states {
		path.States = append(path.States, domain.ForwardingState{ID: direction + "-" + state.node, TenantID: mixedLinuxScope.TenantID,
			Family: family, NodeID: state.node, IngressInterfaceID: state.incoming, RoutingContextID: state.routing, PacketContextID: direction})
	}
	path.StartStateID, path.GoalStateID = path.States[0].ID, path.States[len(path.States)-1].ID
	var hops []domain.PathHopObservation
	var regions []map[string]any
	for i, link := range links {
		current, next := path.States[i], path.States[i+1]
		selection := domain.ForwardingSelection{StateID: current.ID, Kind: domain.ForwardSelected, NextStateID: next.ID,
			RouteID: current.ID + "-route", NextHopID: next.ID + "-neighbor", OutgoingInterfaceID: link.outgoing, LinkID: link.link}
		path.Selections = append(path.Selections, selection)
		hop := domain.PathHopObservation{Selection: selection, ReceivingInterfaceID: next.IngressInterfaceID, Link: domain.PathLinkIP,
			SelectedPrefix: netip.MustParsePrefix(link.prefix), ConnectedPrefix: netip.MustParsePrefix(link.connected), OutgoingMTU: 1500, IncomingMTU: 1500}
		if link.gateway != "" {
			hop.Gateway = netip.MustParseAddr(link.gateway)
		}
		hops = append(hops, hop)
		regions = append(regions, map[string]any{"selection": selection, "packets": map[string]any{
			"source": map[string]netip.Addr{"first": source, "last": source}, "destination": map[string]netip.Addr{"first": destination, "last": destination},
			"protocols": []uint16{6}, "destinationPorts": map[string]int{"first": firstPort, "last": lastPort},
		}})
	}
	return path, hops, regions
}
