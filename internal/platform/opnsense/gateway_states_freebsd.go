//go:build freebsd

package opnsense

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strconv"
	"time"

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

// ClearGuardedStates removes only validated exact-flow state identities after
// the native guard denies new sessions. Never flush a host, interface or the
// whole state table; independent flows retain their state.
func ClearGuardedStates(ctx context.Context, lock *os.File, rules []domain.OPNsenseRuleEvidence, ingresses []IngressIdentity) error {
	if ctx == nil || lock == nil {
		return ErrGatewayStates
	}
	if _, err := ObserveRouteGuard(ctx, rules, ingresses, true); err != nil {
		return err
	}
	raw, err := query(ctx, "/sbin/pfctl", "-P", "-vv", "-s", "states")
	if err != nil {
		return err
	}
	states, ok := managedGatewayStateSelection(raw, rules, true)
	if !ok {
		return ErrGatewayStates
	}
	for _, state := range states {
		creator, err := strconv.ParseUint(state.creatorID, 16, 32)
		if err != nil {
			return ErrGatewayStates
		}
		// pfctl renders creatorid in hexadecimal and accepts the same radix.
		selector := state.id + "/" + strconv.FormatUint(creator, 16)
		call, cancel := context.WithTimeout(ctx, 2*time.Second)
		worker := exec.CommandContext(call, "/sbin/pfctl", "-k", "id", "-k", selector)
		worker.Dir = "/"
		worker.Env = []string{"LC_ALL=C", "PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin"}
		worker.ExtraFiles = []*os.File{lock}
		var output, diagnostic commandOutput
		worker.Stdout, worker.Stderr = &output, &diagnostic
		err = worker.Run()
		cancel()
		if err != nil {
			return err
		}
	}
	raw, err = query(ctx, "/sbin/pfctl", "-P", "-vv", "-s", "states")
	if err != nil {
		return err
	}
	states, ok = managedGatewayStateSelection(raw, rules, true)
	if !ok || len(states) != 0 {
		return ErrGatewayStates
	}
	_, err = ObserveRouteGuard(ctx, rules, ingresses, true)
	return err
}
