//go:build freebsd

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/agent"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/opnsense"
)

func automaticEnrolledPolicySupported(platform domain.NodeEnrollmentPlatform) bool {
	return platform == domain.NodeEnrollmentOPNsense
}

func deriveEnrolledPolicyProfile(ctx context.Context, directory string, state localEnrollmentState, credential *v1.NodeCredential,
	challenge domain.DevicePolicyTargetChallenge, key ed25519.PrivateKey,
) (domain.SignedDevicePolicyTargetResult, error) {
	unsupported := func(err error) (domain.SignedDevicePolicyTargetResult, error) {
		slog.Info("automatic OPNsense policy preparation unavailable", "reason", err)
		return domain.SignDevicePolicyTargetResult(domain.DevicePolicyTargetResult{
			Challenge: challenge, ObservedAt: time.Now().UTC(), FailureCode: "unsupported",
		}, key)
	}
	if challenge.Admission == nil || !automaticEnrolledPolicySupported(challenge.Admission.Platform) || challenge.Scope.NamespaceID != "root" {
		return unsupported(errEnrolledPolicyConfig)
	}
	options, err := discoverEnrolledOPNsenseProfile(ctx, directory, state, credential, challenge)
	if err != nil {
		return unsupported(err)
	}
	proof, err := agent.ReportableOPNsenseDevicePolicyTarget(ctx, challenge, *options.OPNsenseModel, key)
	if err != nil || proof.Result.FailureCode != "" {
		return proof, err
	}
	if proof.Result.OPNsense == nil {
		return unsupported(errEnrolledPolicyConfig)
	}
	options.OPNsenseModel = &proof.Result.OPNsense.Program.Model
	if err := storeDerivedPolicyProfile(directory, options); err != nil {
		return unsupported(fmt.Errorf("save verified local profile: %w", err))
	}
	return proof, nil
}

func discoverEnrolledOPNsenseProfile(ctx context.Context, directory string, state localEnrollmentState, credential *v1.NodeCredential,
	challenge domain.DevicePolicyTargetChallenge,
) (enrolledPolicyConfig, error) {
	var empty enrolledPolicyConfig
	management, err := discoverEnrolledOPNsenseManagement(ctx, state, credential)
	if err != nil {
		return empty, err
	}
	var root uint32
	observed, err := (agent.OPNsenseInventoryCollector{ExpectedJailID: &root, DiscoverClients: true}).Collect(ctx)
	if err != nil || observed.Clients == nil {
		return empty, fmt.Errorf("no verified ingress clients: %w", errEnrolledPolicyConfig)
	}
	anchor, gateways, err := opnsense.ReadEnrollmentReservations(ctx)
	if err != nil {
		return empty, fmt.Errorf("read native policy reservations: %w", err)
	}
	model, err := enrolledOPNsenseModel(challenge.Scope, anchor, gateways, observed, management)
	if err != nil {
		return empty, err
	}
	if err := discoverEnrolledOPNsenseResolver(ctx, directory, challenge.Scope, &model); err != nil {
		return empty, err
	}
	if err := agent.VerifyOPNsenseRecoveryWatch(); err != nil {
		return empty, err
	}
	dataDevices := make(map[string]bool, len(model.Sources)+len(model.Egresses))
	for _, source := range model.Sources {
		dataDevices[source.Device] = true
	}
	for _, exit := range model.Egresses {
		dataDevices[exit.Gateway.Device] = true
	}
	if _, err := opnsense.ObserveManagementPath(ctx, management, dataDevices); err != nil {
		return empty, err
	}
	return enrolledPolicyConfig{ResourceID: challenge.ResourceID, OPNsenseModel: &model, OPNsenseManagement: &management}, nil
}

// The operator declares the existing resolver. The node supplies the scope
// and signs only after the native listener and PF integration are verified.
func discoverEnrolledOPNsenseResolver(ctx context.Context, directory string, scope domain.NodeRecoveryScope, model *domain.OPNsensePolicyModel) error {
	path := filepath.Join(directory, "dnsmasq-pf.json")
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	var declared struct {
		ResolverID         string `json:"resolverId"`
		Generation         uint64 `json:"generation,string"`
		IngressDevice      string `json:"ingressDevice"`
		IdleTimeoutSeconds uint32 `json:"idleTimeoutSeconds"`
	}
	if !privateEnrolledPolicySettings(directory, path) || readAuthorizeInput(path, &declared, 4096) != nil {
		return fmt.Errorf("read private Dnsmasq declaration: %w", errEnrolledPolicyConfig)
	}
	model.DNSResolver = &domain.OPNsenseDNSResolver{
		Scope:         domain.DNSResolverScope{Node: scope, IngressPointID: "node", ResolverID: declared.ResolverID, Generation: declared.Generation},
		IngressDevice: declared.IngressDevice, IdleTimeoutSeconds: declared.IdleTimeoutSeconds,
	}
	if !compiler.ValidOPNsenseDNSResolver(*model) {
		return fmt.Errorf("Dnsmasq declaration does not match observed ingress: %w", errEnrolledPolicyConfig)
	}
	plan, err := opnsense.CompileDnsmasqPFPlan(opnsense.DnsmasqPFBinding{Scope: model.DNSResolver.Scope,
		IngressDevice: declared.IngressDevice, IdleTimeout: time.Duration(declared.IdleTimeoutSeconds) * time.Second}, nil)
	if err != nil {
		return err
	}
	_, err = opnsense.PrepareDnsmasqPFPlan(ctx, plan)
	return err
}

func discoverEnrolledOPNsenseManagement(ctx context.Context, state localEnrollmentState, credential *v1.NodeCredential) (opnsense.ManagementPath, error) {
	connection, err := discoverEnrolledManagementConnection(ctx, state, credential)
	if err != nil {
		return opnsense.ManagementPath{}, err
	}
	device, err := opnsense.ManagementDevice(ctx, connection.endpoint.Addr())
	if err != nil {
		return opnsense.ManagementPath{}, err
	}
	return opnsense.ManagementPath{Device: device, Source: connection.source, Endpoint: connection.endpoint,
		TLSName: connection.name, CAPEM: state.CAPEM, PeerKeyDigest: connection.peerDigest, ClientCertificate: connection.certificate}, nil
}

func enrolledOPNsenseModel(scope domain.NodeRecoveryScope, anchor opnsense.EnrollmentPolicyAnchor, gateways []domain.OPNsenseGateway,
	observed agent.NativeInventoryCensus, management opnsense.ManagementPath,
) (domain.OPNsensePolicyModel, error) {
	var empty domain.OPNsensePolicyModel
	interfaces := make(map[string]domain.InventoryInterface, len(observed.Interfaces))
	internal := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("fc00::/7")}
	for _, row := range observed.Interfaces {
		link := row.Interface
		if _, duplicate := interfaces[link.NativeName]; duplicate {
			return empty, errEnrolledPolicyConfig
		}
		interfaces[link.NativeName] = link
		if link.Link == domain.InventoryLinkDown {
			continue
		}
		native, err := net.InterfaceByName(link.NativeName)
		if err != nil || native.Flags&net.FlagLoopback != 0 {
			continue
		}
		addresses, err := native.Addrs()
		if err != nil {
			return empty, err
		}
		for _, raw := range addresses {
			prefix, err := netip.ParsePrefix(raw.String())
			if err == nil && prefix.Addr().IsGlobalUnicast() && !prefix.Addr().Is4In6() && prefix.Bits() > 0 {
				internal = append(internal, prefix.Masked())
			}
		}
	}
	model := domain.OPNsensePolicyModel{TenantID: scope.TenantID, NodeID: scope.NodeID, NamespaceID: scope.NamespaceID,
		SystemVersion: domain.OPNsenseScopedRuleVersion, Lease: anchor.Lease}
	seen := map[string]bool{}
	families, anchorObserved := map[int]bool{}, false
	for _, row := range observed.Clients.Clients {
		client, link := row.Client, interfaces[row.Interface]
		key, assigned := strings.CutPrefix(link.NativeConfigID, "interfaces/")
		eligible := client.Kind == "lan" && client.State == "observed" && slices.Contains(client.Sources, "dhcp-v4") ||
			client.Kind == "wireguard" && slices.Contains(client.Sources, "wireguard-allowed-ips")
		if !eligible || !assigned || link.Link == domain.InventoryLinkDown || link.MTU < 1280 || row.Interface == management.Device || client.Visibility != domain.SubjectIndividual {
			continue
		}
		for _, raw := range client.Addresses {
			host, err := netip.ParsePrefix(raw)
			if err != nil || !host.Addr().IsGlobalUnicast() || host.Addr().Is4In6() || host.Bits() != host.Addr().BitLen() || seen[row.Interface+"/"+host.String()] {
				return empty, errEnrolledPolicyConfig
			}
			seen[row.Interface+"/"+host.String()] = true
			sum := sha256.Sum256([]byte(key + "/" + client.LocalKey + "/" + host.String()))
			model.Sources = append(model.Sources, domain.OPNsensePolicySource{SubjectID: "observed-" + hex.EncodeToString(sum[:12]),
				InterfaceKey: key, Device: row.Interface, Source: host})
			families[host.Addr().BitLen()] = true
			anchorObserved = anchorObserved || key == anchor.InterfaceKey && host == anchor.Source
		}
	}
	if !anchorObserved || len(model.Sources) > domain.MaxRoleBindingPrefixes {
		return empty, fmt.Errorf("no current client evidence for the reserved ingress anchor: %w", errEnrolledPolicyConfig)
	}
	for _, gateway := range gateways {
		link := interfaces[gateway.Device]
		if gateway.Device != management.Device && link.NativeConfigID == "interfaces/"+gateway.InterfaceKey &&
			link.Link != domain.InventoryLinkDown && link.MTU >= 1280 && link.MTU <= 65535 && families[gateway.NextHop.BitLen()] {
			model.Egresses = append(model.Egresses, domain.OPNsensePolicyEgress{ID: gateway.Name, Gateway: gateway, MinimumMTU: link.MTU})
		}
	}
	slices.SortFunc(internal, func(a, b netip.Prefix) int { return a.Bits() - b.Bits() })
	excluded := []netip.Prefix{}
	for _, prefix := range internal {
		if !slices.ContainsFunc(excluded, func(known netip.Prefix) bool { return known.Contains(prefix.Addr()) }) {
			excluded = append(excluded, prefix)
		}
	}
	var internet []netip.Prefix
	if families[32] {
		internet = append(internet, netip.MustParsePrefix("0.0.0.0/0"))
	}
	if families[128] {
		internet = append(internet, netip.MustParsePrefix("::/0"))
	}
	var err error
	model.Scope, err = (domain.LinuxBlockScope{SchemaVersion: domain.LinuxBlockScopeVersion, InternetDestinations: internet,
		InternalDestinations: excluded, ManagementDestinations: managementDestinationPrefixes(management.Source, management.Endpoint.Addr()),
	}).Canonical()
	return model, err
}

func bindDerivedPolicyCredential(state localEnrollmentState, credential *v1.NodeCredential, options *enrolledPolicyConfig) error {
	management, model := options.OPNsenseManagement, options.OPNsenseModel
	probe, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	target, targetErr := resolveEnrolledManagementTarget(probe, credential.GetInventoryEndpoint())
	cancel()
	origin, originErr := enrollmentOrigin(state.Controller)
	if targetErr != nil || originErr != nil || management == nil || !target.contains(management.Endpoint) || management.TLSName != origin.Hostname() ||
		management.CAPEM != state.CAPEM || model == nil || model.NodeID != credential.GetNodeId() || model.NamespaceID != credential.GetNamespaceId() || model.TenantID != state.Tenant {
		return opnsense.ErrManagementPath
	}
	certificate, err := state.transportCertificate(credential, state.TLSPrivateKey)
	if err != nil {
		return err
	}
	management.ClientCertificate = &certificate
	return nil
}
