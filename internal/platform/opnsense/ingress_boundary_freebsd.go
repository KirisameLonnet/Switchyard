//go:build freebsd

package opnsense

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"strings"

	"switchyard/internal/domain"
)

var ErrIngressBoundary = errors.New("OPNsense managed ingress default deny could not be verified")

type IngressIdentity struct {
	Device string     `json:"device"`
	Source netip.Addr `json:"source"`
}

var explicitTranslation = regexp.MustCompile(`^(?:nat|rdr|binat) on ([a-zA-Z0-9_-]+) `)

// VerifyIngressBoundary checks current PF ordering for exact managed hosts.
// Unknown PF anchors, applicable address translation and skipped interfaces
// cannot support this gateway-only transaction profile.
func VerifyIngressBoundary(ctx context.Context, ingresses []IngressIdentity, rules []domain.OPNsenseRuleEvidence) error {
	return verifyIngressBoundary(ctx, ingresses, rules, false)
}

func verifyIngressBoundary(ctx context.Context, ingresses []IngressIdentity, rules []domain.OPNsenseRuleEvidence, protected bool) error {
	if ctx == nil || len(ingresses) == 0 || len(ingresses) > maxScopedGateways || len(rules) > maxScopedGateways {
		return ErrIngressBoundary
	}
	active, err := observeActiveRuleSet(ctx)
	if err != nil || active.root != active.expanded {
		return fmt.Errorf("%w: PF root or expanded rules unavailable", ErrIngressBoundary)
	}
	interfaces, err := query(ctx, "/sbin/pfctl", "-vvs", "Interfaces")
	if err != nil || interfaces == "" {
		return fmt.Errorf("%w: PF interface inventory unavailable", ErrIngressBoundary)
	}
	translations, err := query(ctx, "/sbin/pfctl", "-P", "-a", "*", "-s", "nat")
	if err != nil {
		return fmt.Errorf("%w: native address translation inventory unavailable", ErrIngressBoundary)
	}
	selected := make(map[IngressIdentity][]domain.OPNsenseFilterRule, len(ingresses))
	activeDigest := hashObservation(active.expanded)
	for _, rule := range rules {
		if !rule.Valid() || !protected && rule.PFRulesDigest != activeDigest {
			return ErrIngressBoundary
		}
		key := IngressIdentity{rule.Rule.Device, rule.Rule.Source}
		selected[key] = append(selected[key], rule.Rule)
	}
	deviceGroups := make(map[string]map[string]bool)
	for _, ingress := range ingresses {
		if !validGateway(ingress.Device) || !managementAddress(ingress.Source) || len(selected[ingress]) == 0 {
			return ErrIngressBoundary
		}
		groups := deviceGroups[ingress.Device]
		if groups == nil {
			groups, err = observeIngressGroups(ctx, ingress.Device)
			if err != nil || !pfDeviceFiltered(interfaces, ingress.Device, groups) {
				return fmt.Errorf("%w: managed device is unavailable or skipped", ErrIngressBoundary)
			}
			deviceGroups[ingress.Device] = groups
		}
		boundary := ingressBoundary{ingress.Device, groups, ingress.Source, selected[ingress]}
		if !protected && !boundary.authorizedOrder(active.root) || protected && !boundary.protectedOrder(active.root) {
			return fmt.Errorf("%w: live order or rule scope is unsupported", ErrIngressBoundary)
		}
		if !boundary.translationDisjoint(translations) {
			return fmt.Errorf("%w: native address translation can affect the managed ingress", ErrIngressBoundary)
		}
		delete(selected, ingress)
	}
	if len(selected) != 0 {
		return ErrIngressBoundary
	}
	checkInterfaces, err := query(ctx, "/sbin/pfctl", "-vvs", "Interfaces")
	if err != nil {
		return ErrIngressBoundary
	}
	for device, groups := range deviceGroups {
		currentGroups, err := observeIngressGroups(ctx, device)
		if err != nil || !maps.Equal(currentGroups, groups) || !pfDeviceFiltered(checkInterfaces, device, groups) {
			return ErrIngressBoundary
		}
	}
	if current, err := query(ctx, "/sbin/pfctl", "-P", "-a", "*", "-s", "nat"); err != nil || current != translations {
		return ErrIngressBoundary
	}
	current, err := observeActiveRuleSet(ctx)
	if err != nil || !current.sameRules(active) {
		return ErrIngressBoundary
	}
	return nil
}

func observeIngressGroups(ctx context.Context, device string) (map[string]bool, error) {
	output, err := query(ctx, "/sbin/ifconfig", device)
	if err != nil || !strings.HasPrefix(output, device+":") {
		return nil, ErrIngressBoundary
	}
	groups := map[string]bool{"all": true}
	for line := range strings.SplitSeq(output, "\n") {
		if listed, yes := strings.CutPrefix(strings.TrimSpace(line), "groups:"); yes {
			for _, group := range strings.Fields(listed) {
				if !validGateway(group) {
					return nil, ErrIngressBoundary
				}
				groups[group] = true
			}
		}
	}
	return groups, nil
}

func pfDeviceFiltered(output, device string, groups map[string]bool) bool {
	var present bool
	for line := range strings.SplitSeq(output, "\n") {
		name, skipped := strings.CutSuffix(line, " (skip)")
		if skipped && (name == device || groups[name]) {
			return false
		}
		present = present || line == device
	}
	return present
}

func (b ingressBoundary) translationDisjoint(translations string) bool {
	for line := range strings.SplitSeq(translations, "\n") {
		if line == "" || strings.HasPrefix(line, "no nat ") || strings.HasPrefix(line, "no rdr ") {
			continue
		}
		match := explicitTranslation.FindStringSubmatch(line)
		if match == nil || match[1] == b.device || b.groups[match[1]] {
			return false
		}
	}
	return true
}
