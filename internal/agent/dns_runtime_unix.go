//go:build linux || freebsd

package agent

import (
	"context"
	"net/netip"
	"slices"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/linuxnft"
)

// DNSRuntimeResolverConfig is local node configuration for already provisioned
// resolver bindings. No browser request can supply any of these fields.
type DNSRuntimeResolverConfig struct {
	ResolverID       string                    `json:"resolverId"`
	Generation       uint64                    `json:"generation"`
	Groups           []domain.DNSDomainGroup   `json:"groups"`
	ClientNetworks   []netip.Prefix            `json:"clientNetworks,omitempty"`
	ResponseSequence string                    `json:"responseSequence,omitempty"`
	IngressDevice    string                    `json:"ingressDevice,omitempty"`
	TimeoutSeconds   uint32                    `json:"timeoutSeconds"`
	LinuxProfile     *linuxnft.LinuxDNSProfile `json:"linuxProfile,omitempty"`
}

// CollectDNSRuntime keeps operational observations apart from configuration
// preview. A missing or unverified native program records a reason and no
// membership. Inventory reporting itself can continue normally.
func CollectDNSRuntime(ctx context.Context, scope domain.InventoryObservationScope, source domain.InventorySourceKind, configs []DNSRuntimeResolverConfig) []domain.DNSRuntimeObservation {
	// The OpenWrt firewall path preinstalls one set per (group, family) and
	// plans up to MaxOpenWrtDNSGroups groups, so its runtime report must be
	// able to describe the same resolver. Other backends keep the smaller
	// native alias batch bound.
	groups := domain.DNSRuntimeGroupLimit
	if source == domain.InventoryOpenWrtNetifd {
		groups = domain.MaxOpenWrtDNSGroups
	}
	if ctx == nil || len(configs) > groups {
		return nil
	}
	var result []domain.DNSRuntimeObservation
	seen := map[string]bool{}
	for _, config := range configs {
		if config.ResolverID == "" || !compiler.ValidDNSDomainGroupID(config.ResolverID) || config.Generation == 0 || seen[config.ResolverID] ||
			len(config.Groups) == 0 || len(config.Groups)+len(result) > groups {
			return nil
		}
		seen[config.ResolverID] = true
		resolver := domain.DNSResolverScope{Node: scope.NodeRecoveryScope, IngressPointID: scope.IngressPointID, ResolverID: config.ResolverID, Generation: config.Generation}
		for _, group := range config.Groups {
			if !compiler.ValidDNSDomainGroupReference(group.Version) || group.Version.TenantID != scope.TenantID {
				return nil
			}
		}
		backend := domain.DNSRuntimeBackend(source)
		if backend == "" {
			return nil
		}
		sets, reason := collectNativeDNSRuntime(ctx, source, resolver, config)
		now := time.Now().UTC()
		groups := map[domain.DNSGroupVersion]bool{}
		for _, group := range config.Groups {
			if groups[group.Version] {
				return nil
			}
			groups[group.Version] = true
			observation := domain.DNSRuntimeObservation{Resolver: resolver, Group: group.Version, Backend: backend, ObservedAt: now,
				State: domain.DNSRuntimeUnavailable, Reason: reason}
			if reason == "" {
				observation.Reason = domain.DNSRuntimeNativeUnverified
				sampleNativeDNSRuntime(&observation, sets, now)
			}
			result = append(result, observation)
		}
	}
	return result
}

func sampleNativeDNSRuntime(observation *domain.DNSRuntimeObservation, sets []domain.DNSAddressSet, now time.Time) {
	pair := make([]domain.DNSAddressSet, 0, 2)
	for _, set := range sets {
		if set.Key.Resolver == observation.Resolver && set.Key.Group == observation.Group {
			valid, err := compiler.AcceptNativeDNSAddressSet(set.Key, nil, set)
			if err != nil || !now.Before(set.FreshUntil) || set.ObservedAt.After(now) {
				return
			}
			pair = append(pair, valid)
		}
	}
	if len(pair) != 2 {
		return
	}
	slices.SortFunc(pair, func(a, b domain.DNSAddressSet) int {
		if a.Key.Family == b.Key.Family {
			return 0
		}
		if a.Key.Family == domain.PathIPv4 {
			return -1
		}
		return 1
	})
	if pair[0].Key.Family != domain.PathIPv4 || pair[1].Key.Family != domain.PathIPv6 {
		return
	}
	observation.State, observation.Reason = domain.DNSRuntimeObserved, ""
	observation.ObservedAt = pair[0].ObservedAt
	observation.FreshUntil = pair[0].FreshUntil
	for _, set := range pair {
		if set.ObservedAt.Before(observation.ObservedAt) {
			observation.ObservedAt = set.ObservedAt
		}
		if set.FreshUntil.Before(observation.FreshUntil) {
			observation.FreshUntil = set.FreshUntil
		}
		members := set.Members[:min(domain.DNSRuntimeSampleLimit, len(set.Members))]
		observation.Families = append(observation.Families, domain.DNSRuntimeSample{Family: set.Key.Family, Expiry: set.Expiry,
			MemberCount: uint32(len(set.Members)), Snapshot: set.Snapshot, Members: slices.Clone(members)})
	}
}
