package etcd

import (
	"slices"
	"testing"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func TestProtectionPreparationsReachesTerminalBehindRelay(t *testing.T) {
	stage := func(id string, phase domain.NativeStage, prerequisites ...string) compiler.StagedRouteStep {
		return compiler.StagedRouteStep{Step: domain.NativePlanStep{ID: id, Stage: phase, Prerequisites: prerequisites}}
	}
	relay := stage("relay", domain.ActivateIngress, "origin-protection", "relay-return", "terminal")
	steps := map[string]compiler.StagedRouteStep{
		"origin-protection": stage("origin-protection", domain.ProtectIngress),
		"relay-return":      stage("relay-return", domain.PrepareReturn),
		"terminal":          stage("terminal", domain.ActivateIngress, "relay-return", "terminal-egress", "origin-protection"),
		"terminal-egress":   stage("terminal-egress", domain.PrepareEgress),
	}
	var got []string
	for _, step := range protectionPreparations(steps, relay, "origin-protection") {
		got = append(got, step.Step.ID)
	}
	if !slices.Equal(got, []string{"relay-return", "terminal-egress"}) {
		t.Fatalf("ingress protection must wait for preparations before starting downstream activation: %v", got)
	}
}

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

func TestScheduledPFActivationWindowAtProtectionFloor(t *testing.T) {
	cutoff := time.Date(2026, 12, 4, 1, 5, 3, 0, time.UTC)
	deps := routedDependencyChecks{protectionEnds: cutoff}
	for _, tc := range []struct {
		remaining time.Duration
		canIssue  bool
		want      time.Duration
	}{
		{18*time.Second - time.Millisecond, false, 18*time.Second - time.Millisecond},
		{18 * time.Second, true, 18 * time.Second},
		{18*time.Second + 577*time.Millisecond, true, 18*time.Second + 577*time.Millisecond},
		{32 * time.Second, true, 24 * time.Second},
	} {
		window := routeStageExecutionWindow(cutoff.Add(-tc.remaining), scheduledRouteStageTTL, deps, true)
		if window != tc.want || (window >= minimumScheduledNativeActivation) != tc.canIssue {
			t.Errorf("hold remaining %s: got window %s, want %s with issuance %t", tc.remaining, window, tc.want, tc.canIssue)
		}
	}
}

func TestOpenWrtActivationWindowCannotOutlastItsLocalProtectionSample(t *testing.T) {
	issued := time.Date(2026, 12, 3, 19, 34, 39, 924_000_000, time.UTC)
	protectObserved := time.Date(2026, 12, 3, 19, 34, 27, 26_000_000, time.UTC)
	local := routedDependencyChecks{localExpiresAt: protectObserved.Add(routeStageReadinessLifetime)}
	local.add(routedDependencyChecks{localExpiresAt: issued.Add(27 * time.Second)})
	got := openWrtActivationWindow(issued, 24*time.Second, local.localExpiresAt)
	if got != 17*time.Second+102*time.Millisecond || got >= 18*time.Second {
		t.Fatalf("the stale local protection must delay activation: %s", got)
	}
	got = openWrtActivationWindow(issued, 24*time.Second, issued.Add(28*time.Second))
	if got != 24*time.Second {
		t.Fatalf("fresh paired preparations should admit the full activation window: %s", got)
	}
}
