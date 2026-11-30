//go:build linux

package main

import "switchyard/internal/domain"

func loadNodeRouteRecovery(command, path, _ string) (nodeRouteRecoveryLocal, error) {
	var config struct {
		nodeLinuxReturnConfig
		RecoveryID string `json:"recoveryId"`
	}
	if command != "node-routed-inspect-recovery" || readAuthorizeInput(path, &config, 128<<10) != nil {
		return nodeRouteRecoveryLocal{}, domain.ErrNodeRecoveryProof
	}
	return nodeRouteRecoveryLocal{authority: config.Authority, scope: config.Scope, recoveryID: config.RecoveryID,
		inspect: config.InspectLinuxRouteRecovery}, nil
}
