//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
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
	unsupported := func(err error) (domain.SignedDevicePolicyTargetResult, error) {
		slog.Info("automatic OpenWrt policy preparation unavailable", "reason", err)
		return domain.SignDevicePolicyTargetResult(domain.DevicePolicyTargetResult{
			Challenge: challenge, ObservedAt: time.Now().UTC(), FailureCode: "unsupported",
		}, key)
	}
	if challenge.Admission == nil || !automaticEnrolledPolicySupported(challenge.Admission.Platform) || challenge.Scope.NamespaceID != "root" {
		return unsupported(errEnrolledPolicyConfig)
	}
	options, err := discoverEnrolledOpenWrtProfile(ctx, state, credential, challenge)
	if err != nil {
		return unsupported(err)
	}
	proof, err := agent.ReportableOpenWrtDevicePolicyTarget(ctx, challenge, *options.OpenWrtModel, options.OpenWrtRouteLeases, key)
	if err != nil || proof.Result.FailureCode != "" {
		return proof, err
	}
	var exact compiler.OpenWrtPolicyCapabilities
	if err := json.Unmarshal(proof.Result.OpenWrt, &exact); err != nil {
		return unsupported(err)
	}
	if err := agent.VerifyOpenWrtPolicyExecution(ctx, *options.OpenWrtManagement, exact.Preparation); err != nil {
		return unsupported(err)
	}
	options.OpenWrtModel = &exact.Model
	for i := range exact.Bootstrap.Leases {
		options.OpenWrtRouteLeases[i] = exact.Bootstrap.Leases[i].Lease
	}
	if err := storeDerivedPolicyProfile(directory, options); err != nil {
		return unsupported(fmt.Errorf("save verified local profile: %w", err))
	}
	return proof, nil
}

type enrolledOpenWrtLink struct {
	native openwrt.NetworkInterface
	device *net.Interface
	v4     []netip.Prefix
}

func discoverEnrolledOpenWrtProfile(ctx context.Context, state localEnrollmentState, credential *v1.NodeCredential,
	challenge domain.DevicePolicyTargetChallenge,
) (enrolledPolicyConfig, error) {
	var empty enrolledPolicyConfig
	attachment, reservations, err := openwrt.ReadEnrollmentReservations(ctx)
	if err != nil {
		return empty, fmt.Errorf("read neutral firewall and route reservations: %w", err)
	}
	census, err := openwrt.ReadInventory(ctx)
	if err != nil {
		return empty, fmt.Errorf("read active OpenWrt interfaces: %w", err)
	}
	links, err := enrolledOpenWrtLinks(census)
	if err != nil {
		return empty, err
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
		return empty, fmt.Errorf("no verified DHCP ingress: %w", errEnrolledPolicyConfig)
	}
	lanName, replySubnet, sources, err := enrolledOpenWrtIngress(links, observed.Clients.Clients)
	if err != nil {
		return empty, err
	}
	lan := links[lanName]
	lease := domain.OpenWrtForwardLease{LeaseID: attachment, NetworkInterface: lanName}
	management, err := discoverEnrolledManagement(ctx, state, credential, links)
	if err != nil {
		return empty, err
	}
	scope, err := enrolledOpenWrtDestinations(links, management)
	if err != nil {
		return empty, err
	}
	probe := enrolledOpenWrtRouteSample(scope)
	if !probe.IsValid() {
		return empty, fmt.Errorf("no usable IPv4 route lookup sample: %w", errEnrolledPolicyConfig)
	}
	model := compiler.OpenWrtPolicyModel{Scope: &scope, NodeID: challenge.Scope.NodeID, NamespaceID: challenge.Scope.NamespaceID,
		OwnerTenant: challenge.Scope.TenantID, Lease: lease, Sources: sources}
	paths := make([]domain.OpenWrtPolicyRouteLease, 0, len(reservations))
	for _, row := range reservations {
		egress, ok := links[row.Network]
		if !ok || egress.device == lan.device || egress.native.Protocol == "wireguard" || egress.device.MTU < 576 || egress.device.MTU > 65535 {
			return empty, fmt.Errorf("reserved route lacks a separate active IPv4 egress: %w", errEnrolledPolicyConfig)
		}
		model.Egresses = append(model.Egresses, compiler.OpenWrtPolicyEgress{ID: row.ID, LeaseID: row.ID,
			Interface: egress.device.Name, Gateway: row.Gateway, Mark: row.Mark, Mask: row.Mask, Table: row.Table,
			LookupPriority: row.Lookup, TerminalPriority: row.Terminal, MaxPacketBytes: uint32(egress.device.MTU)})
		paths = append(paths, domain.OpenWrtPolicyRouteLease{IngressNetwork: lanName, Path: domain.OpenWrtNativeRouteLease{
			Forward: lease, EgressNetwork: row.Network, IPv4: &row.Sections, Reply: &domain.OpenWrtReplyPrefixes{IPv4: replySubnet},
			Native: domain.NativeRouteLease{Device: uint64(namespace.Dev), Inode: namespace.Ino, Ingress: lan.device.Name,
				Egress: egress.device.Name, Mark: row.Mark, Mask: row.Mask, Table: row.Table, LookupPriority: row.Lookup,
				TerminalPriority: row.Terminal, Packets: []domain.NativeRoutePacket{{Source: sources[0].Source.Addr(), Destination: probe, Gateway: row.Gateway}}},
		}})
		if _, err := openwrt.ObserveManagementPath(ctx, management, egress.device.Name); err != nil {
			return empty, fmt.Errorf("management overlaps a reserved egress: %w", err)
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
			if err == nil && prefix.Addr().Is4() && prefix.Addr().IsGlobalUnicast() {
				link.v4 = append(link.v4, prefix)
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

func enrolledOpenWrtDestinations(links map[string]enrolledOpenWrtLink, management openwrt.ManagementPath) (domain.LinuxBlockScope, error) {
	internal := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16")}
	for _, link := range links {
		for _, prefix := range link.v4 {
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
		InternetDestinations: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, InternalDestinations: excluded,
		ManagementDestinations: []netip.Prefix{netip.PrefixFrom(management.Source, 32), netip.PrefixFrom(management.Endpoint.Addr(), 32)},
	}).Canonical()
}

func enrolledOpenWrtRouteSample(scope domain.LinuxBlockScope) netip.Addr {
	// This is an offline FIB lookup. No sample packets are transmitted.
	for _, raw := range []string{"198.51.100.253", "203.0.113.253", "192.0.2.253"} {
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
	endpoint, err := netip.ParseAddrPort(credential.GetInventoryEndpoint())
	if err != nil || !endpoint.Addr().Is4() || state.CAPEM == "" {
		return empty, openwrt.ErrManagementPath
	}
	origin, err := enrollmentOrigin(state.Controller)
	if err != nil {
		return empty, err
	}
	cert, err := state.transportCertificate(credential, state.TLSPrivateKey)
	if err != nil {
		return empty, err
	}
	roots, err := state.roots()
	if err != nil {
		return empty, err
	}
	dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: 4 * time.Second}, Config: &tls.Config{
		MinVersion: tls.VersionTLS12, ServerName: origin.Hostname(), RootCAs: roots, Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"},
	}}
	connection, err := dialer.DialContext(ctx, "tcp4", endpoint.String())
	if err != nil {
		return empty, fmt.Errorf("verify enrolled management endpoint: %w", err)
	}
	defer connection.Close()
	local, localErr := netip.ParseAddrPort(connection.LocalAddr().String())
	remote, remoteErr := netip.ParseAddrPort(connection.RemoteAddr().String())
	tlsState := connection.(*tls.Conn).ConnectionState()
	if localErr != nil || remoteErr != nil || remote != endpoint || len(tlsState.VerifiedChains) == 0 || tlsState.NegotiatedProtocol != "h2" {
		return empty, openwrt.ErrManagementPath
	}
	network := ""
	for name, link := range links {
		if slices.ContainsFunc(link.v4, func(p netip.Prefix) bool { return p.Addr() == local.Addr() }) {
			if network != "" {
				return empty, openwrt.ErrManagementPath
			}
			network = name
		}
	}
	if network == "" {
		return empty, openwrt.ErrManagementPath
	}
	peer := sha256.Sum256(tlsState.VerifiedChains[0][0].RawSubjectPublicKeyInfo)
	return openwrt.ManagementPath{Network: network, Source: local.Addr(), Endpoint: endpoint, TLSName: origin.Hostname(),
		CAPEM: state.CAPEM, PeerKeyDigest: hex.EncodeToString(peer[:]), ClientCertificate: &cert}, nil
}

func bindDerivedPolicyCredential(state localEnrollmentState, credential *v1.NodeCredential, options *enrolledPolicyConfig) error {
	management := options.OpenWrtManagement
	endpoint, endpointErr := netip.ParseAddrPort(credential.GetInventoryEndpoint())
	origin, originErr := enrollmentOrigin(state.Controller)
	if endpointErr != nil || originErr != nil || management == nil || management.Endpoint != endpoint || management.TLSName != origin.Hostname() ||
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
