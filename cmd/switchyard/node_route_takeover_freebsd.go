//go:build freebsd

package main

import (
	"context"
	"crypto/ed25519"

	"switchyard/internal/agent"
	"switchyard/internal/domain"
	"switchyard/internal/platform/opnsense"
)

func loadNodeRouteTakeover(command, path, managementPath string) (nodeRouteTakeoverLocal, error) {
	var config struct {
		nodeOPNsenseReturnConfig
		nodeRouteTakeoverParameters
	}
	var management opnsense.ManagementPath
	if command != "node-opnsense-stage-takeover" || readAuthorizeInput(path, &config, 128<<10) != nil ||
		readAuthorizeInput(managementPath, &management, 128<<10) != nil {
		return nodeRouteTakeoverLocal{}, domain.ErrNodeRecoveryProof
	}
	return nodeRouteTakeoverLocal{authority: config.Authority, scope: config.Scope, params: config.nodeRouteTakeoverParameters,
		stage: func(ctx context.Context, c domain.RouteTakeoverChallenge, key ed25519.PrivateKey, read agent.RouteTakeoverReader) (domain.SignedRouteTakeover, error) {
			return agent.StageOPNsenseRouteTakeover(ctx, management, c, key, read)
		}}, nil
}
