//go:build freebsd

package opnsense

import (
	"context"
	"encoding/xml"
	"net"
	"net/netip"
	"strings"

	"golang.org/x/sys/unix"
	"switchyard/internal/domain"
)

type MeshOriginProbe struct {
	domain.OPNsenseRuleLease
	Gateway string `json:"gateway"`
}

// DiscoverMeshOriginProbes reads the enabled exact leases in the existing
// native model. The active rule and routes are independently checked below.
func DiscoverMeshOriginProbes() []MeshOriginProbe {
	raw, err := readInventoryConfigBytes()
	if err != nil {
		return nil
	}
	defer clear(raw)
	var model struct {
		Rules []struct {
			UUID        string `xml:"uuid,attr"`
			Description string `xml:"description"`
			Gateway     string `xml:"gateway"`
			Action      string `xml:"action"`
			Enabled     string `xml:"enabled"`
		} `xml:"OPNsense>Firewall>Filter>rules>rule"`
	}
	if xml.Unmarshal(raw, &model) != nil {
		return nil
	}
	var result []MeshOriginProbe
	for _, row := range model.Rules {
		lease, owned := strings.CutPrefix(row.Description, "switchyard:")
		if !owned || row.Action != "pass" || row.Enabled != "1" || !domain.ValidOPNsenseRuleScope(row.UUID, lease, row.Gateway) {
			continue
		}
		result = append(result, MeshOriginProbe{domain.OPNsenseRuleLease{UUID: row.UUID, Lease: lease}, row.Gateway})
		if len(result) == domain.MaxInventoryForwardingSamples/2 {
			break
		}
	}
	return result
}

func ObserveMeshOrigin(ctx context.Context, probe MeshOriginProbe) (domain.InventoryOPNsensePath, error) {
	var empty domain.InventoryOPNsensePath
	evidence, err := ObserveScopedRule(ctx, probe.UUID, probe.Lease, probe.Gateway)
	if err != nil {
		return empty, err
	}
	r := evidence.Rule
	if err := verifyMeshForwardingEnabled(r.Source.Is6(), r.Device, r.TargetGateway.Device); err != nil {
		return empty, err
	}
	target := r.TargetGateway.NextHop
	if target.Is6() && target.IsLinkLocalUnicast() {
		target = target.WithZone(r.TargetGateway.Device)
	}
	next, err := ObserveReturnRoute(ctx, target)
	if err != nil {
		return empty, err
	}
	reply, err := ObserveReturnRoute(ctx, r.Source)
	if err != nil {
		return empty, err
	}
	path := domain.InventoryOPNsensePath{Rule: evidence, NextHop: next, Return: reply}
	if !path.Valid() {
		return empty, ErrReturnRoute
	}
	if err := VerifyIngressBoundary(ctx, []IngressIdentity{{Device: r.Device, Source: r.Source}}, []domain.OPNsenseRuleEvidence{evidence}); err != nil {
		return empty, err
	}
	if err := VerifyMeshInterfaceUntranslated(ctx, r.TargetGateway.Device, r.Source); err != nil {
		return empty, err
	}
	latest, err := ObserveScopedRule(ctx, probe.UUID, probe.Lease, probe.Gateway)
	if err != nil || latest != evidence {
		return empty, ErrScopedRule
	}
	return path, nil
}

func verifyMeshForwardingEnabled(ipv6 bool, devices ...string) error {
	family := "net.inet.ip.forwarding"
	if ipv6 {
		family = "net.inet6.ip6.forwarding"
	}
	if enabled, err := unix.SysctlUint32(family); err != nil || enabled != 1 {
		return ErrReturnRoute
	}
	for _, device := range devices {
		iface, err := net.InterfaceByName(device)
		if err != nil || iface.Flags&(net.FlagUp|net.FlagRunning) != net.FlagUp|net.FlagRunning {
			return ErrReturnRoute
		}
	}
	return nil
}

// VerifyMeshInterfaceUntranslated rejects any native translation on the
// selected transit link and detects a ruleset change during the observation.
func VerifyMeshInterfaceUntranslated(ctx context.Context, device string, source netip.Addr) error {
	before, err := query(ctx, "/sbin/pfctl", "-P", "-a", "*", "-s", "nat")
	if err != nil {
		return ErrIngressBoundary
	}
	groups, err := observeIngressGroups(ctx, device)
	if err != nil || !(ingressBoundary{device: device, groups: groups, source: source}).translationDisjoint(before) {
		return ErrIngressBoundary
	}
	after, err := query(ctx, "/sbin/pfctl", "-P", "-a", "*", "-s", "nat")
	if err != nil || before != after {
		return ErrIngressBoundary
	}
	return nil
}
