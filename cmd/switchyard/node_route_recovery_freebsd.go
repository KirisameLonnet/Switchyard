//go:build freebsd

package main

import (
	"context"
	"crypto/ed25519"

	"switchyard/internal/agent"
	"switchyard/internal/domain"
	"switchyard/internal/platform/opnsense"
)

func loadNodeRouteRecovery(command, path, managementPath string) (nodeRouteRecoveryLocal, error) {
	var config struct {
		nodeOPNsenseReturnConfig
		RecoveryID string `json:"recoveryId"`
	}
	var management opnsense.ManagementPath
	if command != "node-opnsense-inspect-recovery" || readAuthorizeInput(path, &config, 128<<10) != nil ||
		readAuthorizeInput(managementPath, &management, 128<<10) != nil {
		return nodeRouteRecoveryLocal{}, domain.ErrNodeRecoveryProof
	}
	return nodeRouteRecoveryLocal{authority: config.Authority, scope: config.Scope, recoveryID: config.RecoveryID,
		inspect: func(ctx context.Context, challenge domain.RouteRecoveryChallenge, projection []byte, key ed25519.PrivateKey,
			read agent.RouteRecoveryReader) (domain.SignedRouteRecovery, error) {
			return agent.InspectOPNsenseRouteRecovery(ctx, management, challenge, projection, key, read)
		}}, nil
}
