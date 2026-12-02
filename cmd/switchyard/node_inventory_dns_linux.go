//go:build linux

package main

import (
	"context"
	"crypto/ed25519"

	"switchyard/internal/agent"
	"switchyard/internal/domain"
)

func collectInstalledDNSRuntime(ctx context.Context, reporter agent.InventoryReporter, key ed25519.PrivateKey, path string) []domain.DNSRuntimeObservation {
	if reporter.Source.Kind == domain.InventoryOpenWrtNetifd {
		return agent.CollectInstalledOpenWrtDNSRuntime(ctx, reporter)
	}
	var deployed nodeLinuxReturnConfig
	if readAuthorizeInput(path, &deployed, 128<<10) != nil || deployed.Scope != reporter.Scope.NodeRecoveryScope {
		return nil
	}
	return deployed.CollectInstalledLinuxDNSRuntime(ctx, reporter, key)
}
