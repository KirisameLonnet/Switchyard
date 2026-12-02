//go:build freebsd

package main

import (
	"context"
	"crypto/ed25519"

	"switchyard/internal/agent"
	"switchyard/internal/domain"
)

func collectInstalledDNSRuntime(context.Context, agent.InventoryReporter, ed25519.PrivateKey, string) []domain.DNSRuntimeObservation {
	return nil
}
