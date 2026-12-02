//go:build freebsd

package main

import (
	"context"
	"crypto/ed25519"

	"switchyard/internal/agent"
	"switchyard/internal/domain"
)

func collectInstalledDNSRuntime(ctx context.Context, reporter agent.InventoryReporter, _ ed25519.PrivateKey, _ string) []domain.DNSRuntimeObservation {
	return agent.CollectInstalledOPNsenseDNSRuntime(ctx, reporter)
}
