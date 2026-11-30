//go:build switchyard_isolated_test && linux

package main

import (
	"net/netip"

	"switchyard/internal/domain"
)

// The Linux policy witness starts at its local ingress. Its separate source
// attachment binds the complete path back through PF to the original client.
func mixedReverseWitness(fam mixedNativeFamily, observed domain.OPNsenseRuleEvidence, forPF bool) map[string]any {
	source, destination := netip.MustParseAddr(fam.source), netip.MustParseAddr(fam.destination)
	client := mixedNativeState{"client", "client-lan", "main"}
	pf := mixedNativeState{mixedPFScope.NodeID, "vtnet0", "fib-0"}
	linux := mixedNativeState{mixedLinuxScope.NodeID, "lan", "table-101"}
	exit := mixedNativeState{"exit", "peer_chosen", "main"}
	replyLinux := mixedNativeState{mixedLinuxScope.NodeID, "chosen", "table-254"}
	replyPF := mixedNativeState{mixedPFScope.NodeID, "vtnet1", "fib-0"}
	linuxExit, exitGateway := "203.0.113.65", "203.0.113.66"
	if fam.family == domain.PathIPv6 {
		linuxExit, exitGateway = "2001:db8:300::65", "2001:db8:300::66"
	}
	forwardStates := []mixedNativeState{linux, exit}
	returnStates := []mixedNativeState{exit, replyLinux}
	forwardLinks := []mixedNativeHop{{"chosen", "exit-link", fam.defaultRoute, fam.exit, exitGateway}}
	returnLinks := []mixedNativeHop{{"peer_chosen", "exit-link", fam.lan, fam.exit, linuxExit}}
	scope := mixedLinuxScope
	if forPF {
		scope = mixedPFScope
		forwardStates = append([]mixedNativeState{client, pf}, forwardStates...)
		forwardLinks = append([]mixedNativeHop{
			{"client-lan", "client-link", fam.defaultRoute, fam.lan, fam.linuxLAN},
			{"vtnet1", "transit-link", netip.PrefixFrom(destination, destination.BitLen()).String(), fam.transit, observed.Rule.TargetGateway.NextHop.String()},
		}, forwardLinks...)
		returnStates = append(returnStates, replyPF, client)
		returnLinks = append(returnLinks, mixedNativeHop{"lan", "transit-link", fam.lan, fam.transit, fam.pfLinux},
			mixedNativeHop{"vtnet0", "client-link", fam.lan, fam.lan, ""})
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

func mixedReverseAttachment(fam mixedNativeFamily, observed domain.OPNsenseRuleEvidence) domain.PathWitnessInput {
	source, destination := netip.MustParseAddr(fam.source), netip.MustParseAddr(fam.destination)
	reply, replyHops, _ := mixedNativeDirection(fam.family, "attachment-reply", []mixedNativeState{
		{mixedLinuxScope.NodeID, "chosen", "table-254"}, {mixedPFScope.NodeID, "vtnet1", "fib-0"}, {"client", "client-lan", "main"},
	}, []mixedNativeHop{{"lan", "transit-link", fam.lan, fam.transit, fam.pfLinux}, {"vtnet0", "client-link", fam.lan, fam.lan, ""}},
		observed.PFRulesDigest, destination, source, 0, 65535)
	original, originalHops, _ := mixedNativeDirection(fam.family, "attachment-original", []mixedNativeState{
		{"client", "client-lan", "main"}, {mixedPFScope.NodeID, "vtnet0", "fib-0"}, {mixedLinuxScope.NodeID, "lan", "table-101"},
	}, []mixedNativeHop{{"client-lan", "client-link", fam.defaultRoute, fam.lan, fam.linuxLAN},
		{"vtnet1", "transit-link", netip.PrefixFrom(destination, destination.BitLen()).String(), fam.transit, observed.Rule.TargetGateway.NextHop.String()}},
		observed.PFRulesDigest, source, destination, 18081, 18081)
	return domain.PathWitnessInput{Trace: domain.PathTraceInput{TenantID: mixedLinuxScope.TenantID, Family: fam.family, Forward: reply, Return: original},
		PacketContexts: []domain.PathPacketContext{{ID: "attachment-reply", Source: destination, Destination: source, Length: 1500},
			{ID: "attachment-original", Source: source, Destination: destination, Length: 1500}},
		ForwardHops: replyHops, ReturnHops: originalHops, IngressSourceRange: netip.PrefixFrom(destination, destination.BitLen())}
}
