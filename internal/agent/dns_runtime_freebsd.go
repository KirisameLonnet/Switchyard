//go:build freebsd

package agent

import (
	"context"
	"time"

	"switchyard/internal/domain"
	"switchyard/internal/platform/opnsense"
)

func collectNativeDNSRuntime(ctx context.Context, source domain.InventorySourceKind, resolver domain.DNSResolverScope, config DNSRuntimeResolverConfig) ([]domain.DNSAddressSet, string) {
	if source != domain.InventoryOPNsenseConfigd {
		return nil, domain.DNSRuntimeUnsupported
	}
	plan, err := opnsense.CompileDnsmasqPFPlan(opnsense.DnsmasqPFBinding{Scope: resolver, IngressDevice: config.IngressDevice,
		IdleTimeout: time.Duration(config.TimeoutSeconds) * time.Second}, config.Groups)
	if err != nil {
		return nil, domain.DNSRuntimeUnsupported
	}
	observed, err := opnsense.ObserveDnsmasqPFAddressSets(ctx, plan, 1)
	if err != nil {
		return nil, domain.DNSRuntimeNativeUnverified
	}
	return observed, ""
}
