//go:build freebsd

package agent

import (
	"context"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/opnsense"
)

// PrepareOPNsensePolicyCandidate compiles the new policy within the supplied
// owned policy model, then takes a verified native preflight. No firewall
// rule is installed and the original configuration is preserved.
func PrepareOPNsensePolicyCandidate(ctx context.Context, intent domain.ResolvedPolicy, model domain.OPNsensePolicyModel) (domain.OPNsensePolicyPreparation, error) {
	if ctx == nil || intent.TenantID != model.TenantID {
		return domain.OPNsensePolicyPreparation{}, opnsense.ErrPolicy
	}
	program, err := compiler.CompileOPNsensePolicyProgram(intent.TenantID, intent.Policy, model)
	if err != nil {
		return domain.OPNsensePolicyPreparation{}, err
	}
	return opnsense.PreparePolicy(ctx, program)
}
