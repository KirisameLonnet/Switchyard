package etcd

import (
	"testing"
	"time"
)

func TestScheduledPFExecutionWindowRespectsNativeProtection(t *testing.T) {
	now := time.Date(2026, 12, 3, 1, 49, 38, 0, time.UTC)
	for _, tc := range []struct {
		name        string
		protection  time.Duration
		scheduledPF bool
		want        time.Duration
	}{
		{"short current sample can refresh during PF apply", 60 * time.Second, true, 24 * time.Second},
		{"a pending native hold cannot be extended", 19 * time.Second, true, 19 * time.Second},
		{"expired native hold cannot be reused", -time.Second, true, -time.Second},
		{"other permits remain bounded by the current sample", 60 * time.Second, false, 6 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deps := routedDependencyChecks{expiresAt: now.Add(6 * time.Second)}
			deps.add(routedDependencyChecks{protectionEnds: now.Add(tc.protection)})
			deps.add(routedDependencyChecks{protectionEnds: now.Add(80 * time.Second)})
			if got := routeStageExecutionWindow(now, scheduledRouteStageTTL, deps, tc.scheduledPF); got != tc.want {
				t.Fatalf("activation window = %s, want %s", got, tc.want)
			}
		})
	}
}
