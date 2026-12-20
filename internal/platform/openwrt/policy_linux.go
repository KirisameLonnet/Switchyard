//go:build linux

package openwrt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/inventory"
	"switchyard/internal/platform/linuxroute"
)

// PolicyRouteLease is an explicit native lease for one compiled class. The
// same egress declarations may serve many classes; each source is checked
// against the kernel so preexisting source rules cannot silently win.
type PolicyRouteLease = domain.OpenWrtPolicyRouteLease
type PolicyCandidate = domain.OpenWrtPolicyCandidate
type PolicyPreparation = domain.OpenWrtPolicyPreparation

const PolicyPreparationVersion = "switchyard.openwrt-policy-preparation.v2"

type PolicyAnchor struct {
	LocalDestinations    []netip.Prefix        `json:"localDestinations"`
	Forward              FW4ForwardObservation `json:"forward"`
	ClassifierJumpDigest string                `json:"classifierJumpSha256"`
	ClassifierDigest     string                `json:"classifierSha256"`
	NFTVersion           string                `json:"nftVersion"`
}

func ObservePolicyAnchor(ctx context.Context, lease domain.OpenWrtForwardLease) (PolicyAnchor, error) {
	var empty PolicyAnchor
	forward, err := ObserveFW4ForwardLease(ctx, lease)
	if err != nil {
		return empty, err
	}
	generated, err := nativeQuery(ctx, "/sbin/fw4", "print")
	if err != nil || observationDigest(generated) != forward.Native.FW4GeneratedDigest {
		return empty, errors.Join(ErrChanged, err)
	}
	classifier, err := observeFW4Classifier(ctx, forward.Chain, lease.LeaseID, string(generated))
	if err != nil {
		return empty, err
	}
	version, err := nativeQuery(ctx, "/usr/sbin/nft", "--version")
	fields := strings.Fields(string(version))
	if err != nil || len(fields) < 2 || fields[0] != "nftables" || !strings.HasPrefix(fields[1], "v") {
		return empty, ErrPlatform
	}
	routes, err := inventory.ObserveLocalRoutes(ctx)
	if err != nil {
		return empty, err
	}
	local := []netip.Prefix{}
	for _, route := range routes.Routes {
		if route.Table == domain.LinuxLocalRouteTable && route.Destination.IsValid() && route.Destination.Addr().IsGlobalUnicast() {
			local = append(local, route.Destination)
		}
	}
	slices.SortFunc(local, func(a, b netip.Prefix) int {
		if n := a.Addr().Compare(b.Addr()); n != 0 {
			return n
		}
		return a.Bits() - b.Bits()
	})
	local = slices.Compact(local)
	return PolicyAnchor{Forward: forward, ClassifierJumpDigest: classifier.JumpDigest, ClassifierDigest: classifier.ActiveDigest, NFTVersion: strings.TrimPrefix(fields[1], "v"), LocalDestinations: local}, nil
}

// PreparePolicy verifies all native route declarations, both fw4 hooks and
// the complete native syntax. It writes neither UCI nor active rules.
func PreparePolicy(ctx context.Context, candidate PolicyCandidate) (PolicyPreparation, error) {
	var empty PolicyPreparation
	fragment, err := compiler.RenderOpenWrtPolicy(candidate.Program)
	if err != nil || len(candidate.Paths) != len(candidate.Program.Routing.Routes) {
		return empty, errors.Join(ErrFW4RoutedPlan, err)
	}
	before, paths, err := observePolicyPaths(ctx, candidate)
	if err != nil {
		return empty, err
	}
	generated, err := nativeQuery(ctx, "/sbin/fw4", "print")
	if err != nil || observationDigest(generated) != before.Native.FW4GeneratedDigest {
		return empty, errors.Join(ErrChanged, err)
	}
	classifier, err := observeFW4Classifier(ctx, before.Chain, candidate.Program.Lease.LeaseID, string(generated))
	if err != nil {
		return empty, err
	}
	anchor, err := ObservePolicyAnchor(ctx, candidate.Program.Lease)
	if err != nil || candidate.Program.Routing.Forwarding.BaseDigest != before.ActiveChainDigest ||
		candidate.Program.Routing.Prerouting.BaseDigest != classifier.ActiveDigest || candidate.Program.Routing.NFTVersion != anchor.NFTVersion {
		return empty, errors.Join(ErrChanged, err)
	}
	dir, err := openFW4FragmentDirectory()
	if err != nil {
		return empty, err
	}
	defer dir.Close()
	original, _, err := readFW4Fragment(int(dir.Fd()), fw4DefinitionsFilename(before.Chain))
	if err != nil || observationDigest(original) != before.DefinitionsDigest {
		return empty, errors.Join(ErrChanged, err)
	}
	dns, err := prepareOpenWrtPolicyDNS(ctx, candidate, original)
	if err != nil {
		return empty, err
	}
	chains, err := observeRoutedChains(ctx, candidate.Program.Lease)
	if err != nil {
		return empty, err
	}
	ruleset, ok := substituteFW4Definitions(generated, fragment, before.Chain)
	if !ok {
		return empty, ErrFW4Lease
	}
	if err := checkFW4Candidate(ctx, ruleset); err != nil {
		return empty, err
	}
	after, latestPaths, err := observePolicyPaths(ctx, candidate)
	if err != nil || !reflect.DeepEqual(before, after) || paths != latestPaths {
		return empty, errors.Join(ErrChanged, err)
	}
	latest, err := observeFW4Classifier(ctx, after.Chain, candidate.Program.Lease.LeaseID, string(generated))
	if err != nil || classifier != latest {
		return empty, errors.Join(ErrChanged, err)
	}
	return PolicyPreparation{SchemaVersion: PolicyPreparationVersion, Candidate: candidate, Expected: priorFW4BlockState(after),
		ClassifierJumpDigest: classifier.JumpDigest, ClassifierDigest: classifier.ActiveDigest, RoutingDigest: paths,
		CandidateDefinitionsDigest: observationDigest(fragment), CandidateFW4Digest: observationDigest(ruleset), OriginalDefinitions: original,
		PriorForwardDigest: chains.result.ForwardDigest, PriorClassifierDigest: chains.result.ClassifierDigest, DNS: dns}, nil
}

func observePolicyPaths(ctx context.Context, candidate PolicyCandidate) (FW4ForwardObservation, string, error) {
	var empty FW4ForwardObservation
	if err := compiler.ValidateOpenWrtPolicy(candidate.Program); err != nil || len(candidate.Paths) != len(candidate.Program.Routing.Routes) {
		return empty, "", ErrFW4RoutedPlan
	}
	before, err := ObserveFW4ForwardLease(ctx, candidate.Program.Lease)
	if err != nil {
		return empty, "", err
	}
	for _, source := range candidate.Program.Routing.ManagedSources {
		if !source.Source.IsValid() || source.Source != source.Source.Masked() ||
			!domain.ValidLinuxUnicastRange(source.Source.Addr(), domain.LastPrefixAddress(source.Source)) ||
			!slices.ContainsFunc(before.Native.Interfaces, func(row NetworkInterface) bool {
				return row.L3Device == source.Interface && row.Up && row.Available && !row.Pending && !row.Dynamic
			}) {
			return empty, "", ErrFW4BindingConflict
		}
	}
	device, inode := candidate.NamespaceDevice, candidate.NamespaceInode
	if device == 0 && inode == 0 && len(candidate.Paths) > 0 {
		device, inode = candidate.Paths[0].Path.Native.Device, candidate.Paths[0].Path.Native.Inode
	}
	var root unix.Stat_t
	if unix.Stat("/proc/1/ns/net", &root) != nil || uint64(root.Dev) != device || root.Ino != inode {
		return empty, "", ErrRoutedLease
	}
	declarations := map[string][]byte{}
	readSection := func(name string) ([]byte, error) {
		if !validUCISectionName(name) {
			return nil, ErrRoutedLease
		}
		if raw, ok := declarations[name]; ok {
			return raw, nil
		}
		query, _ := json.Marshal(map[string]string{"config": "network", "section": name})
		raw, err := nativeQuery(ctx, "/bin/ubus", "call", "uci", "get", string(query))
		if err != nil {
			return nil, err
		}
		declarations[name] = raw
		return raw, nil
	}
	replies := make([]linuxroute.NetifdReply, len(candidate.Paths))
	forwardingChecked := map[[5]string]bool{}
	for index, route := range candidate.Program.Routing.Routes {
		leased := candidate.Paths[index]
		path := leased.Path
		ingress := availableLeaseInterface(before.Native, leased.IngressNetwork)
		egress := availableLeaseInterface(before.Native, path.EgressNetwork)
		if !validUCISectionName(leased.IngressNetwork) || path.Forward != candidate.Program.Lease || path.Reply == nil || ingress.L3Device != route.Ingress || egress.L3Device != route.Egress ||
			path.Native.Device != device || path.Native.Inode != inode || path.Native.Ingress != route.Ingress || path.Native.Egress != route.Egress || path.Native.Mark != route.Mark || path.Native.Mask != route.Mask ||
			path.Native.Table != route.Table || path.Native.LookupPriority != route.LookupPriority || path.Native.TerminalPriority != route.TerminalPriority || len(path.Native.Packets) != 1 || route.WireGuard != nil {
			return empty, "", fmt.Errorf("%w: class %d native lease", ErrRoutedLease, index)
		}
		packet := path.Native.Packets[0]
		// A set-backed route proves one representative member; the complete
		// member list is verified from the installed interval set.
		destination, ok := candidate.Program.Routing.RouteDestinationSample(route)
		sourceOK := !route.SourceLast.IsValid() && packet.Source == route.Source ||
			route.SourceLast.IsValid() && packet.Source.IsValid() && packet.Source.BitLen() == route.Source.BitLen() &&
				route.Source.Compare(packet.Source) <= 0 && packet.Source.Compare(route.LastSource()) <= 0
		if !ok || !sourceOK || packet.Destination != destination || packet.Gateway != route.Gateway ||
			packet.DeviceRoute != route.DeviceRoute || packet.DestinationLast.IsValid() != route.DestinationLast.IsValid() ||
			packet.DestinationLast.IsValid() && packet.DestinationLast.Addr != route.DestinationLast {
			return empty, "", ErrRoutedLease
		}
		family, sections := "rule", path.IPv4
		reply := linuxroute.NetifdReply{Prefix: path.Reply.IPv4, Gateway: path.Reply.IPv4Gateway, GatewayPrefix: path.Reply.IPv4GatewayPrefix, SampleSource: packet.Source}
		if route.Source.Is6() {
			family, sections = "rule6", path.IPv6
			reply = linuxroute.NetifdReply{Prefix: path.Reply.IPv6, Gateway: path.Reply.IPv6Gateway, GatewayPrefix: path.Reply.IPv6GatewayPrefix, SampleSource: packet.Source}
		}
		replies[index] = reply
		if sections == nil || (path.IPv4 != nil) != (family == "rule") || (path.IPv6 != nil) != (family == "rule6") || !reply.Prefix.IsValid() {
			return empty, "", ErrRoutedReply
		}
		if leased.VerifyFW4Forwarding {
			protocol := "ipv4"
			if family == "rule6" {
				protocol = "ipv6"
			}
			key := [5]string{leased.IngressNetwork, route.Ingress, path.EgressNetwork, route.Egress, protocol}
			if !forwardingChecked[key] {
				if err := VerifyFW4MeshForwarding(ctx, leased.IngressNetwork, route.Ingress, path.EgressNetwork, route.Egress, protocol); err != nil {
					return empty, "", err
				}
				forwardingChecked[key] = true
			}
		}
		lookup, err := readSection(sections.Lookup)
		if err != nil || !matchesRoutedUCIRule(lookup, sections.Lookup, family, path.Native, false) {
			return empty, "", errors.Join(ErrRoutedLease, err)
		}
		terminal, err := readSection(sections.Terminal)
		if err != nil || !matchesRoutedUCIRule(terminal, sections.Terminal, family, path.Native, true) {
			return empty, "", errors.Join(ErrRoutedLease, err)
		}
		nativeRoute, err := readSection(sections.Route)
		if err != nil || !matchesRoutedUCIDefault(nativeRoute, sections.Route, family, path.EgressNetwork, route.Table, route.Gateway) {
			return empty, "", errors.Join(ErrRoutedLease, err)
		}
	}
	var ownedSinks []linuxroute.NetifdOwnedSink
	addOwnedSink := func(dns *domain.OpenWrtDNSPolicy) {
		if dns == nil || dns.Gate == nil || dns.Gate.UpstreamSink == nil {
			return
		}
		sink := linuxroute.NetifdOwnedSink{
			Device:   dns.Gate.UpstreamSink.Device,
			Table:    dns.Gate.UpstreamSink.Table,
			Priority: dns.Gate.UpstreamSink.Priority,
		}
		if !slices.Contains(ownedSinks, sink) {
			ownedSinks = append(ownedSinks, sink)
		}
	}
	addOwnedSink(candidate.Program.DNS)
	addOwnedSink(candidate.PreviousDNS)
	kernel, err := linuxroute.InspectNetifdPolicyRepliesWithSinks(ctx, candidate.Program.Routing, device, inode, replies, ownedSinks)
	if err != nil {
		return empty, "", err
	}
	after, err := ObserveFW4ForwardLease(ctx, candidate.Program.Lease)
	if err != nil || !reflect.DeepEqual(before, after) {
		return empty, "", errors.Join(ErrChanged, err)
	}
	raw, err := json.Marshal(struct {
		Declarations map[string][]byte
		Kernel       string
		Paths        []PolicyRouteLease
	}{declarations, kernel, candidate.Paths})
	if err != nil {
		return empty, "", err
	}
	return after, observationDigest(raw), nil
}
