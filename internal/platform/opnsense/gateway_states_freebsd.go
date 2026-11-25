//go:build freebsd

package opnsense

import (
	"context"
	"errors"

	"switchyard/internal/domain"
)

var ErrGatewayStates = errors.New("OPNsense existing states do not match the published traffic classes and gateway choices")

func CheckGatewayStates(ctx context.Context, rules []domain.OPNsenseRuleEvidence) (int, error) {
	if ctx == nil || len(rules) == 0 || len(rules) > maxScopedGateways {
		return 0, ErrGatewayStates
	}
	output, err := query(ctx, "/sbin/pfctl", "-P", "-vv", "-s", "states")
	if err != nil {
		return 0, ErrGatewayStates
	}
	states, ok := managedGatewayStates(output, rules)
	if !ok {
		return 0, ErrGatewayStates
	}
	return len(states), nil
}
