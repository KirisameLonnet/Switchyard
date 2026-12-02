//go:build linux

package agent

import (
	"context"
	"os"
	"time"

	"switchyard/internal/domain"
	"switchyard/internal/platform/linuxnft"
	"switchyard/internal/platform/openwrt"
)

func collectNativeDNSRuntime(ctx context.Context, source domain.InventorySourceKind, resolver domain.DNSResolverScope, config DNSRuntimeResolverConfig) ([]domain.DNSAddressSet, string) {
	if source == domain.InventoryLinuxNetlink {
		if config.LinuxProfile == nil {
			if !localLinuxDnsmasqSupportsNFTSet(ctx) {
				return nil, domain.DNSRuntimeUnsupported
			}
			return nil, domain.DNSRuntimeBindingMissing
		}
		profile := *config.LinuxProfile
		plan, err := linuxnft.CompileLinuxDNSPlan(resolver, profile.Table, time.Duration(config.TimeoutSeconds)*time.Second, config.Groups)
		if err != nil {
			return nil, domain.DNSRuntimeUnsupported
		}
		observed, err := linuxnft.ObserveLinuxDNS(ctx, profile, plan, 1)
		if err != nil {
			return nil, domain.DNSRuntimeNativeUnverified
		}
		return observed, ""
	}
	if source != domain.InventoryOpenWrtNetifd {
		return nil, domain.DNSRuntimeUnsupported
	}
	observed, err := openwrt.ObserveActiveMosDNSAddressSets(ctx, openwrt.MosDNSBinding{
		Scope: resolver, ClientNetworks: config.ClientNetworks, ResponseSequence: config.ResponseSequence,
		FixedTimeout: time.Duration(config.TimeoutSeconds) * time.Second,
	}, config.Groups)
	if err != nil {
		return nil, domain.DNSRuntimeNativeUnverified
	}
	return observed, ""
}

func localLinuxDnsmasqSupportsNFTSet(ctx context.Context) bool {
	for _, path := range []string{"/usr/sbin/dnsmasq", "/usr/bin/dnsmasq"} {
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
			continue
		}
		return linuxnft.LinuxDnsmasqSupportsNFTSet(ctx, path)
	}
	return false
}
