//go:build linux

package main

import "switchyard/internal/domain"

func loadNodeRouteTakeover(command, path, _ string) (nodeRouteTakeoverLocal, error) {
	var config struct {
		nodeLinuxReturnConfig
		nodeRouteTakeoverParameters
	}
	if command != "node-routed-stage-takeover" || readAuthorizeInput(path, &config, 128<<10) != nil {
		return nodeRouteTakeoverLocal{}, domain.ErrNodeRecoveryProof
	}
	return nodeRouteTakeoverLocal{authority: config.Authority, scope: config.Scope, params: config.nodeRouteTakeoverParameters,
		stage: config.StageLinuxRouteTakeover}, nil
}
