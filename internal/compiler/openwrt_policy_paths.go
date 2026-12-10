package compiler

import (
	"errors"
	"fmt"
	"net/netip"
	"switchyard/internal/domain"
)

var ErrOpenWrtPolicyEgressLease = errors.New("selected OpenWrt route lacks a usable native egress declaration")
var ErrOpenWrtPolicyIngressLease = errors.New("selected OpenWrt route lacks one unique native return declaration")

type openWrtEgressLeaseKey struct {
	family            int
	device            string
	gateway           netip.Addr
	mark, mask, table uint32
	lookup, terminal  uint32
}

type openWrtEgressDeclaration struct {
	network  string
	sections domain.OpenWrtPathSections
}

type openWrtIngressDeclaration struct {
	network             string
	reply               netip.Prefix
	verifyFW4Forwarding bool
}

// Recombine the approved ingress and egress declarations. A previous policy
// 's destinations are not limits on the next draft: the native preflight checks
// the full new destination interval again, with the same declared path.
func BuildOpenWrtPolicyCandidateUsingLeases(program domain.OpenWrtPolicyProgram, device, inode uint64,
	leases []domain.OpenWrtPolicyRouteLease,
) (domain.OpenWrtPolicyCandidate, error) {
	candidate := domain.OpenWrtPolicyCandidate{NamespaceDevice: device, NamespaceInode: inode,
		Program: program, Paths: make([]domain.OpenWrtPolicyRouteLease, 0, len(program.Routing.Routes))}
	egress := make(map[openWrtEgressLeaseKey]openWrtEgressDeclaration)
	ingress := make(map[string]map[openWrtIngressDeclaration]bool)
	for _, row := range leases {
		path := row.Path
		native := path.Native
		if path.Forward != program.Lease || path.Reply == nil || row.IngressNetwork == "" || path.EgressNetwork == "" ||
			native.Ingress == "" || native.Egress == "" || native.WireGuard != nil || len(native.Packets) == 0 || len(native.Packets) > 2 {
			return domain.OpenWrtPolicyCandidate{}, ErrOpenWrtPolicyEgressLease
		}
		for _, sample := range native.Packets {
			sections, reply := path.IPv4, path.Reply.IPv4
			if sample.Source.Is6() {
				sections, reply = path.IPv6, path.Reply.IPv6
			}
			if sections == nil || !reply.IsValid() || !reply.Contains(sample.Source) || reply != reply.Masked() ||
				(sample.DeviceRoute && sample.Gateway.IsValid() || !sample.DeviceRoute && (!sample.Gateway.IsValid() || sample.Gateway.BitLen() != sample.Source.BitLen())) {
				return domain.OpenWrtPolicyCandidate{}, ErrOpenWrtPolicyEgressLease
			}
			key := openWrtEgressLeaseKey{sample.Source.BitLen(), native.Egress, sample.Gateway, native.Mark, native.Mask, native.Table, native.LookupPriority, native.TerminalPriority}
			entry := openWrtEgressDeclaration{path.EgressNetwork, *sections}
			if prior, exists := egress[key]; exists && prior != entry {
				return domain.OpenWrtPolicyCandidate{}, ErrOpenWrtPolicyEgressLease
			}
			egress[key] = entry
			if ingress[native.Ingress] == nil {
				ingress[native.Ingress] = make(map[openWrtIngressDeclaration]bool)
			}
			ingress[native.Ingress][openWrtIngressDeclaration{row.IngressNetwork, reply, row.VerifyFW4Forwarding}] = true
		}
	}
	for _, route := range program.Routing.Routes {
		key := openWrtEgressLeaseKey{route.Source.BitLen(), route.Egress, route.Gateway, route.Mark, route.Mask, route.Table, route.LookupPriority, route.TerminalPriority}
		exit, found := egress[key]
		if !found {
			return domain.OpenWrtPolicyCandidate{}, fmt.Errorf("%w: unregistered egress %s", ErrOpenWrtPolicyEgressLease, route.EgressID)
		}
		var origin openWrtIngressDeclaration
		for entry := range ingress[route.Ingress] {
			if entry.reply.Contains(route.Source) {
				if origin.reply.IsValid() {
					return domain.OpenWrtPolicyCandidate{}, fmt.Errorf("%w: more than one ingress declaration for %s", ErrOpenWrtPolicyIngressLease, route.SubjectID)
				}
				origin = entry
			}
		}
		if !origin.reply.IsValid() {
			return domain.OpenWrtPolicyCandidate{}, fmt.Errorf("%w: no ingress declaration for %s", ErrOpenWrtPolicyIngressLease, route.SubjectID)
		}
		// A set-backed selection proves one representative member; the whole
		// member list is verified from the installed set, not one lease per
		// prefix.
		sample, ok := program.Routing.RouteDestinationSample(route)
		if !ok {
			return domain.OpenWrtPolicyCandidate{}, fmt.Errorf("%w: unregistered destination set %s", ErrOpenWrtPolicyEgressLease, route.DestinationSet)
		}
		path := domain.OpenWrtNativeRouteLease{Forward: program.Lease, EgressNetwork: exit.network, Reply: &domain.OpenWrtReplyPrefixes{},
			Native: domain.NativeRouteLease{Device: device, Inode: inode, Ingress: route.Ingress, Egress: route.Egress,
				Mark: route.Mark, Mask: route.Mask, Table: route.Table, LookupPriority: route.LookupPriority, TerminalPriority: route.TerminalPriority,
				Packets: []domain.NativeRoutePacket{{Source: route.Source, Destination: sample,
					DestinationLast: domain.NativeDestinationBound{Addr: route.DestinationLast}, Gateway: route.Gateway, DeviceRoute: route.DeviceRoute}}}}
		if route.Source.Is6() {
			path.IPv6, path.Reply.IPv6 = &exit.sections, origin.reply
		} else {
			path.IPv4, path.Reply.IPv4 = &exit.sections, origin.reply
		}
		candidate.Paths = append(candidate.Paths, domain.OpenWrtPolicyRouteLease{IngressNetwork: origin.network, Path: path,
			VerifyFW4Forwarding: origin.verifyFW4Forwarding})
	}
	return candidate, nil
}
