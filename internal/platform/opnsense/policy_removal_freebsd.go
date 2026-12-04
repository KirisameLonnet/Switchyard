//go:build freebsd

package opnsense

import (
	"context"
	"errors"
	"strings"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

var errPolicyRemovalStates = errors.New("previous OPNsense route-to states have not drained")

func verifyPolicyRemovalRules(ctx context.Context, p domain.OPNsensePolicyPreparation, protecting bool) error {
	if p.Removal == nil {
		return ErrPolicy
	}
	active, err := observeActiveRuleSet(ctx)
	if err != nil {
		return err
	}
	protected, err := compiler.OPNsensePolicyProtectionProgram(p)
	if err != nil {
		return err
	}
	allowed := map[string]bool{}
	for _, rule := range protected.Rules {
		if protecting {
			allowed[rule.UUID] = true
		} else if hasActivePolicyLabel(active, rule.UUID) {
			return ErrPolicy
		}
	}
	for _, rule := range p.Removal.Predecessor.Rules {
		if !allowed[rule.UUID] && hasActivePolicyLabel(active, rule.UUID) {
			return ErrPolicy
		}
	}
	if hasActivePolicyLabel(active, p.Program.Model.Lease.AnchorUUID) {
		return ErrPolicy
	}
	if p.DNS != nil {
		expected := p.Program
		if protecting {
			expected = protected
		}
		_, err := policyActiveRules(ctx, expected, p.Removal.Predecessor, protected)
		return err
	}
	return nil
}

func hasActivePolicyLabel(active activeRuleSet, id string) bool {
	label := `label "` + id + `"`
	return strings.Contains(active.root, label) || strings.Contains(active.expanded, label)
}

func verifyPolicyRemovalStates(ctx context.Context, p domain.OPNsensePolicyPreparation) error {
	if p.Removal == nil {
		return ErrPolicy
	}
	guard, err := compiler.OPNsensePolicyProtectionProgram(p)
	if err != nil {
		return err
	}
	if _, err := policyActiveRules(ctx, guard); err != nil {
		return err
	}
	if err := verifyPolicyRemovalRules(ctx, p, true); err != nil {
		return err
	}
	raw, err := query(ctx, "/sbin/pfctl", "-P", "-vv", "-s", "states")
	if err != nil {
		return errors.Join(ErrGatewayStates, err)
	}
	drained, proved := drainedOPNsensePolicyStates(raw, p.Removal.Predecessor)
	if !proved {
		return ErrGatewayStates
	}
	if !drained {
		return errPolicyRemovalStates
	}
	if _, err := policyActiveRules(ctx, guard); err != nil {
		return err
	}
	return verifyPolicyRemovalRules(ctx, p, true)
}

// WaitPolicyRemovalStates waits under the installed block guard without
// deleting states that may belong to an external PF rule.
func WaitPolicyRemovalStates(ctx context.Context, p domain.OPNsensePolicyPreparation) error {
	wait, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		err := verifyPolicyRemovalStates(wait, p)
		if !errors.Is(err, errPolicyRemovalStates) {
			return err
		}
		select {
		case <-wait.Done():
			return errPolicyRemovalStates
		case <-ticker.C:
		}
	}
}
