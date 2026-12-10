//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"

	"golang.org/x/sys/unix"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/agent"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/inventory"
	"switchyard/internal/platform/openwrt"
)

func automaticEnrolledPolicySupported(platform domain.NodeEnrollmentPlatform) bool {
	return platform == domain.NodeEnrollmentOpenWrt
}

func deriveEnrolledPolicyProfile(ctx context.Context, directory string, state localEnrollmentState, credential *v1.NodeCredential,
	challenge domain.DevicePolicyTargetChallenge, key ed25519.PrivateKey,
) (domain.SignedDevicePolicyTargetResult, error) {
	if challenge.Admission == nil || !automaticEnrolledPolicySupported(challenge.Admission.Platform) || challenge.Scope.NamespaceID != "root" {
		return domain.SignDevicePolicyTargetResult(domain.DevicePolicyTargetResult{
			Challenge: challenge, ObservedAt: time.Now().UTC(), FailureCode: "unsupported",
		}, key)
	}
	options, err := discoverEnrolledOpenWrtProfile(ctx, state, credential, challenge)
	if err != nil {
		return agent.SignOpenWrtTargetFailure(challenge, err, key)
	}
	proof, err := agent.ReportableOpenWrtDevicePolicyTarget(ctx, challenge, *options.OpenWrtModel, options.OpenWrtRouteLeases, key)
	if err != nil || proof.Result.FailureCode != "" {
		return proof, err
	}
	var exact compiler.OpenWrtPolicyCapabilities
	if err := json.Unmarshal(proof.Result.OpenWrt, &exact); err != nil {
		return agent.SignOpenWrtTargetFailure(challenge, err, key)
	}
	if err := agent.VerifyOpenWrtPolicyExecution(ctx, *options.OpenWrtManagement, exact.Preparation); err != nil {
		return agent.SignOpenWrtTargetFailure(challenge, err, key)
	}
	options.OpenWrtModel = &exact.Model
	for i := range exact.Bootstrap.Leases {
		options.OpenWrtRouteLeases[i] = exact.Bootstrap.Leases[i].Lease
	}
	if err := storeDerivedPolicyProfile(directory, options); err != nil {
		return agent.SignOpenWrtTargetFailure(challenge, err, key)
	}
	return proof, nil
}

type enrolledOpenWrtLink struct {
	native openwrt.NetworkInterface
	device *net.Interface
	v4     []netip.Prefix
	v6     []netip.Prefix
}

func discoverEnrolledOpenWrtProfile(ctx context.Context, state localEnrollmentState, credential *v1.NodeCredential,
	challenge domain.DevicePolicyTargetChallenge,
) (enrolledPolicyConfig, error) {
	var empty enrolledPolicyConfig
	attachment, reservations, err := openwrt.ReadEnrollmentReservations(ctx)
	if err != nil {
		return empty, agent.OpenWrtTargetCheckFailed(domain.OpenWrtTargetReservations, err)
	}
	census, err := openwrt.ReadInventory(ctx)
	if err != nil {
		return empty, agent.OpenWrtTargetCheckFailed(domain.OpenWrtTargetIngress, err)
	}
	links, err := enrolledOpenWrtLinks(census)
	if err != nil {
		return empty, agent.OpenWrtTargetCheckFailed(domain.OpenWrtTargetIngress, err)
	}
	var namespace unix.Stat_t
	if err := unix.Stat("/proc/1/ns/net", &namespace); err != nil {
		return empty, err
	}
	collector := agent.OpenWrtInventoryCollector{Linux: agent.LinuxInventoryCollector{
		NamespaceDevice: uint64(namespace.Dev), NamespaceInode: namespace.Ino, DiscoverClients: true,
	}}
	observed, err := collector.Collect(ctx)
	if err != nil || observed.Clients == nil {
		return empty, agent.OpenWrtTargetCheckFailed(domain.OpenWrtTargetIngress, errors.Join(errEnrolledPolicyConfig, err))
	}
	lanName, replySubnet, sources, err := enrolledOpenWrtIngress(links, observed.Clients.Clients)
	if err != nil {
		return empty, agent.OpenWrtTargetCheckFailed(domain.OpenWrtTargetIngress, err)
	}
	lan := links[lanName]
	var replyIPv6 netip.Prefix
	if slices.ContainsFunc(reservations, func(row openwrt.EnrollmentRouteReservation) bool { return row.Gateway.Is6() }) {
		neighbors, err := openwrt.ReadEnrollmentIPv6Neighbors(ctx, lan.device.Name)
		if err != nil {
			return empty, agent.OpenWrtTargetCheckFailed(domain.OpenWrtTargetIPv6Neighbor, err)
		}
		var ipv6 []domain.LinuxForwardBlock
		replyIPv6, ipv6, err = enrolledOpenWrtIPv6Ingress(lanName, lan, observed.Clients.Clients, neighbors)
		if err != nil || len(sources)+len(ipv6) > domain.MaxRoleBindingPrefixes {
			return empty, agent.OpenWrtTargetCheckFailed(domain.OpenWrtTargetIPv6Neighbor, errors.Join(errEnrolledPolicyConfig, err))
		}
		sources = append(sources, ipv6...)
	}
	lease := domain.OpenWrtForwardLease{LeaseID: attachment, NetworkInterface: lanName}
	management, err := discoverEnrolledManagement(ctx, state, credential, links)
	if err != nil {
		return empty, agent.OpenWrtTargetCheckFailed(domain.OpenWrtTargetManagement, err)
	}
	scope, err := enrolledOpenWrtDestinations(links, management, replyIPv6.IsValid())
	if err != nil {
		return empty, err
	}
	model := compiler.OpenWrtPolicyModel{Scope: &scope, NodeID: challenge.Scope.NodeID, NamespaceID: challenge.Scope.NamespaceID,
		OwnerTenant: challenge.Scope.TenantID, Lease: lease, Sources: sources}
	paths := make([]domain.OpenWrtPolicyRouteLease, 0, len(reservations))
	for _, row := range reservations {
		egress, ok := links[row.Network]
		ipv6 := row.Gateway.Is6()
		if !ok || egress.device == lan.device || egress.native.Protocol == "wireguard" || egress.device.MTU < 576 ||
			ipv6 && (egress.device.MTU < 1280 || lan.device.MTU < 1280) || egress.device.MTU > 65535 {
			return empty, agent.OpenWrtTargetCheckFailed(domain.OpenWrtTargetRouteLease, errEnrolledPolicyConfig)
		}
		model.Egresses = append(model.Egresses, compiler.OpenWrtPolicyEgress{ID: row.ID, LeaseID: row.ID,
			Interface: egress.device.Name, Gateway: row.Gateway, Mark: row.Mark, Mask: row.Mask, Table: row.Table,
			LookupPriority: row.Lookup, TerminalPriority: row.Terminal, MaxPacketBytes: uint32(egress.device.MTU)})
		probe := enrolledOpenWrtRouteSample(scope, ipv6)
		source := slices.IndexFunc(sources, func(host domain.LinuxForwardBlock) bool { return host.Source.Addr().Is6() == ipv6 })
		if !probe.IsValid() || source < 0 {
			return empty, agent.OpenWrtTargetCheckFailed(domain.OpenWrtTargetRouteLease, errEnrolledPolicyConfig)
		}
		path := domain.OpenWrtNativeRouteLease{
			Forward: lease, EgressNetwork: row.Network,
			Native: domain.NativeRouteLease{Device: uint64(namespace.Dev), Inode: namespace.Ino, Ingress: lan.device.Name,
				Egress: egress.device.Name, Mark: row.Mark, Mask: row.Mask, Table: row.Table, LookupPriority: row.Lookup,
				TerminalPriority: row.Terminal, Packets: []domain.NativeRoutePacket{{Source: sources[source].Source.Addr(), Destination: probe, Gateway: row.Gateway}}},
		}
		if ipv6 {
			path.IPv6, path.Reply = &row.Sections, &domain.OpenWrtReplyPrefixes{IPv6: replyIPv6}
		} else {
			path.IPv4, path.Reply = &row.Sections, &domain.OpenWrtReplyPrefixes{IPv4: replySubnet}
		}
		paths = append(paths, domain.OpenWrtPolicyRouteLease{IngressNetwork: lanName, Path: path})
		if _, err := openwrt.ObserveManagementPath(ctx, management, egress.device.Name); err != nil {
			return empty, agent.OpenWrtTargetCheckFailed(domain.OpenWrtTargetManagement, err)
		}
	}
	return enrolledPolicyConfig{ResourceID: challenge.ResourceID, OpenWrtModel: &model, OpenWrtManagement: &management, OpenWrtRouteLeases: paths}, nil
}

func enrolledOpenWrtLinks(census openwrt.NativeInventory) (map[string]enrolledOpenWrtLink, error) {
	links := map[string]enrolledOpenWrtLink{}
	owners := map[string]int{}
	for _, row := range census.Interfaces {
		if n := row.Runtime; n != nil && n.L3Device != "" && n.Up && n.Available && !n.Pending {
			owners[n.L3Device]++
		}
	}
	for _, row := range census.Interfaces {
		n := row.Runtime
		if n == nil || row.ConfigurationID == "" || n.Dynamic || !n.Up || !n.Available || n.Pending || owners[n.L3Device] != 1 {
			continue
		}
		dev, err := net.InterfaceByName(n.L3Device)
		if err != nil || dev.Flags&net.FlagUp == 0 {
			return nil, errEnrolledPolicyConfig
		}
		if dev.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := dev.Addrs()
		if err != nil {
			return nil, err
		}
		link := enrolledOpenWrtLink{native: *n, device: dev}
		for _, addr := range addrs {
			prefix, err := netip.ParsePrefix(addr.String())
			if err != nil || !prefix.Addr().IsGlobalUnicast() || prefix.Addr().Is4In6() {
				continue
			}
			if prefix.Addr().Is4() {
				link.v4 = append(link.v4, prefix)
			} else {
				link.v6 = append(link.v6, prefix)
			}
		}
		links[row.Name] = link
	}
	return links, nil
}

func enrolledOpenWrtIngress(links map[string]enrolledOpenWrtLink, clients []inventory.ClientCandidate) (string, netip.Prefix, []domain.LinuxForwardBlock, error) {
	var ingress string
	var reply netip.Prefix
	var sources []domain.LinuxForwardBlock
	addresses := map[netip.Addr]bool{}
	for _, row := range clients {
		c := row.Client
		if c.Kind != "lan" || c.Visibility != domain.SubjectIndividual || c.State != "observed" || !slices.Contains(c.Sources, "dhcp-v4") {
			continue
		}
		link, ok := links[row.Interface]
		if !ok || link.native.Protocol == "wireguard" || ingress != "" && ingress != row.Interface {
			return "", reply, nil, fmt.Errorf("multiple or ambiguous LAN ingress interfaces: %w", errEnrolledPolicyConfig)
		}
		ingress = row.Interface
		for _, raw := range c.Addresses {
			host, err := netip.ParsePrefix(raw)
			if err != nil || host.Bits() != 32 || !host.Addr().Is4() || addresses[host.Addr()] {
				return "", reply, nil, errEnrolledPolicyConfig
			}
			var assigned netip.Prefix
			for _, actual := range link.v4 {
				if !actual.Contains(host.Addr()) {
					continue
				}
				if actual.Addr() == host.Addr() || assigned.IsValid() {
					return "", reply, nil, errEnrolledPolicyConfig
				}
				assigned = actual.Masked()
			}
			if !assigned.IsValid() || reply.IsValid() && assigned != reply {
				return "", reply, nil, errEnrolledPolicyConfig
			}
			reply = assigned
			addresses[host.Addr()] = true
			id := sha256.Sum256([]byte(row.Interface + "/" + c.LocalKey + "/" + raw))
			sources = append(sources, domain.LinuxForwardBlock{SubjectID: "observed-" + hex.EncodeToString(id[:12]), Interface: link.device.Name, Source: host})
		}
	}
	if len(sources) == 0 || len(sources) > domain.MaxRoleBindingPrefixes {
		return "", reply, nil, fmt.Errorf("no individual live LAN DHCP lease: %w", errEnrolledPolicyConfig)
	}
	slices.SortFunc(sources, func(a, b domain.LinuxForwardBlock) int { return a.Source.Addr().Compare(b.Source.Addr()) })
	return ingress, reply, sources, nil
}

func enrolledOpenWrtIPv6Ingress(lanName string, lan enrolledOpenWrtLink, clients []inventory.ClientCandidate, neighbors []inventory.ClientEvidence) (netip.Prefix, []domain.LinuxForwardBlock, error) {
	eligible := map[string]bool{}
	for _, row := range clients {
		c := row.Client
		if row.Interface == lanName && c.Kind == "lan" && c.State == "observed" &&
			c.Visibility == domain.SubjectIndividual && slices.Contains(c.Sources, "dhcp-v4") {
			eligible[c.LocalKey] = true
		}
	}
	seen := map[netip.Addr]string{}
	var reply netip.Prefix
	var sources []domain.LinuxForwardBlock
	for _, neighbor := range neighbors {
		if neighbor.Interface != lan.device.Name {
			continue
		}
		addr, err := netip.ParseAddr(neighbor.Address)
		if err != nil {
			return netip.Prefix{}, nil, err
		}
		if prior := seen[addr]; prior != "" {
			if prior != neighbor.MAC {
				return netip.Prefix{}, nil, errEnrolledPolicyConfig
			}
			continue
		}
		seen[addr] = neighbor.MAC
		if !eligible[neighbor.MAC] {
			continue
		}
		var assigned netip.Prefix
		for _, prefix := range lan.v6 {
			if !prefix.Contains(addr) {
				continue
			}
			if prefix.Addr() == addr || assigned.IsValid() && assigned != prefix.Masked() {
				return netip.Prefix{}, nil, errEnrolledPolicyConfig
			}
			assigned = prefix.Masked()
		}
		if !assigned.IsValid() {
			continue
		}
		if reply.IsValid() && assigned != reply {
			return netip.Prefix{}, nil, errEnrolledPolicyConfig
		}
		reply = assigned
		host := netip.PrefixFrom(addr, 128)
		id := sha256.Sum256([]byte(lanName + "/" + neighbor.MAC + "/" + host.String()))
		sources = append(sources, domain.LinuxForwardBlock{SubjectID: "observed-" + hex.EncodeToString(id[:12]), Interface: lan.device.Name, Source: host})
	}
	if len(sources) == 0 {
		return netip.Prefix{}, nil, errEnrolledPolicyConfig
	}
	slices.SortFunc(sources, func(a, b domain.LinuxForwardBlock) int { return a.Source.Addr().Compare(b.Source.Addr()) })
	return reply, sources, nil
}

func enrolledOpenWrtDestinations(links map[string]enrolledOpenWrtLink, management openwrt.ManagementPath, ipv6 bool) (domain.LinuxBlockScope, error) {
	internal := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16")}
	internet := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	if ipv6 {
		internet = append(internet, netip.MustParsePrefix("::/0"))
		internal = append(internal, netip.MustParsePrefix("fc00::/7"))
	}
	for _, link := range links {
		prefixes := link.v4
		if ipv6 {
			prefixes = slices.Concat(prefixes, link.v6)
		}
		for _, prefix := range prefixes {
			internal = append(internal, prefix.Masked())
		}
	}
	slices.SortFunc(internal, func(a, b netip.Prefix) int { return a.Bits() - b.Bits() })
	excluded := make([]netip.Prefix, 0, len(internal))
	for _, prefix := range internal {
		if !slices.ContainsFunc(excluded, func(known netip.Prefix) bool { return known.Contains(prefix.Addr()) }) {
			excluded = append(excluded, prefix)
		}
	}
	return (domain.LinuxBlockScope{SchemaVersion: domain.LinuxBlockScopeVersion,
		InternetDestinations: internet, InternalDestinations: excluded,
		ManagementDestinations: managementDestinationPrefixes(management.Source, management.Endpoint.Addr()),
	}).Canonical()
}

func enrolledOpenWrtRouteSample(scope domain.LinuxBlockScope, ipv6 bool) netip.Addr {
	// This is an offline FIB lookup. No sample packets are transmitted.
	samples := []string{"198.51.100.253", "203.0.113.253", "192.0.2.253"}
	if ipv6 {
		samples = []string{"2001:db8:1::fd", "2001:db8:2::fd", "2001:db8:3::fd"}
	}
	for _, raw := range samples {
		addr := netip.MustParseAddr(raw)
		if !slices.ContainsFunc(slices.Concat(scope.InternalDestinations, scope.ManagementDestinations), func(p netip.Prefix) bool { return p.Contains(addr) }) {
			return addr
		}
	}
	return netip.Addr{}
}

func discoverEnrolledManagement(ctx context.Context, state localEnrollmentState, credential *v1.NodeCredential,
	links map[string]enrolledOpenWrtLink,
) (openwrt.ManagementPath, error) {
	var empty openwrt.ManagementPath
	connection, err := discoverEnrolledManagementConnection(ctx, state, credential)
	if err != nil {
		return empty, err
	}
	if connection.endpoint.Addr().IsLoopback() {
		if !connection.source.IsLoopback() || connection.source.BitLen() != connection.endpoint.Addr().BitLen() {
			return empty, openwrt.ErrManagementPath
		}
		return openwrt.ManagementPath{Network: openwrt.ManagementLoopbackNetwork, Source: connection.source, Endpoint: connection.endpoint,
			TLSName: connection.name, CAPEM: state.CAPEM, PeerKeyDigest: connection.peerDigest, ClientCertificate: connection.certificate}, nil
	}
	network := ""
	for name, link := range links {
		if slices.ContainsFunc(link.v4, func(p netip.Prefix) bool { return p.Addr() == connection.source }) ||
			slices.ContainsFunc(link.v6, func(p netip.Prefix) bool { return p.Addr() == connection.source }) {
			if network != "" {
				return empty, openwrt.ErrManagementPath
			}
			network = name
		}
	}
	if network == "" {
		return empty, openwrt.ErrManagementPath
	}
	return openwrt.ManagementPath{Network: network, Source: connection.source, Endpoint: connection.endpoint, TLSName: connection.name,
		CAPEM: state.CAPEM, PeerKeyDigest: connection.peerDigest, ClientCertificate: connection.certificate}, nil
}

func bindDerivedPolicyCredential(state localEnrollmentState, credential *v1.NodeCredential, options *enrolledPolicyConfig) error {
	management := options.OpenWrtManagement
	probe, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	target, targetErr := resolveEnrolledManagementTarget(probe, credential.GetInventoryEndpoint())
	cancel()
	origin, originErr := enrollmentOrigin(state.Controller)
	if targetErr != nil || originErr != nil || management == nil || !target.contains(management.Endpoint) || management.TLSName != origin.Hostname() ||
		management.CAPEM != state.CAPEM || options.OpenWrtModel == nil || options.OpenWrtModel.NodeID != credential.GetNodeId() ||
		options.OpenWrtModel.NamespaceID != credential.GetNamespaceId() || options.OpenWrtModel.OwnerTenant != state.Tenant {
		return openwrt.ErrManagementPath
	}
	certificate, err := state.transportCertificate(credential, state.TLSPrivateKey)
	if err != nil {
		return err
	}
	management.ClientCertificate = &certificate
	return nil
}
