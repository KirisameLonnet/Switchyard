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
		{18*time.Second + time.Millisecond, true, 18*time.Second + time.Millisecond},
		{18*time.Second + 577*time.Millisecond, true, 18*time.Second + 577*time.Millisecond},
		{32 * time.Second, true, 24 * time.Second},
	} {
		window := routeStageExecutionWindow(cutoff.Add(-tc.remaining), scheduledRouteStageTTL, deps, true)
		now := cutoff.Add(-tc.remaining)
		code := routeStageWindowCode(now.Add(window), now, minimumScheduledNativeActivation, false)
		if window != tc.want || (code == "") != tc.canIssue ||
			!tc.canIssue && code != domain.RouteStageProtectionWindowInsufficient {
			t.Errorf("hold remaining %s: got window %s, want %s with issuance %t", tc.remaining, window, tc.want, tc.canIssue)
		}
	}
}

func TestOpenWrtWithdrawalRequiresAllLocalSamplesToRefresh(t *testing.T) {
	now := time.Date(2026, 12, 4, 3, 41, 19, 0, time.UTC)
	const floor = 27 * time.Second
	for _, test := range []struct {
		name       string
		sampleAge  time.Duration
		publishLag time.Duration
		want       string
	}{
		{"fresh set with one millisecond of room", 3*time.Second - time.Millisecond, 0, ""},
		{"exact floor", 3 * time.Second, 0, ""},
		{"one millisecond below floor", 3*time.Second + time.Millisecond, 0, domain.RouteStageLocalWindowInsufficient},
		{"decision loses its last millisecond before CAS", 3*time.Second - time.Millisecond, 2 * time.Millisecond, domain.RouteStageLocalWindowInsufficient},
		{"refresh failure retaining the earlier signed sample", 31 * time.Second, 0, domain.RouteStageLocalWindowInsufficient},
	} {
		t.Run(test.name, func(t *testing.T) {
			var checks routedDependencyChecks
			for _, age := range []time.Duration{time.Millisecond, time.Millisecond, test.sampleAge} {
				seen := now.Add(-age).Format(time.RFC3339Nano)
				horizon, _ := routeStageFreshness(seen, now)
				checks.add(routedDependencyChecks{localExpiresAt: horizon})
			}
			window := openWrtActivationWindow(now, 36*time.Second, checks.localExpiresAt)
			if got := routeStageWindowCode(now.Add(window), now.Add(test.publishLag), floor, true); got != test.want {
				t.Fatalf("decision = %q, want %q", got, test.want)
			}
		})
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
	scheduled := routeStageExecutionWindow(issued, scheduledRouteStageTTL,
		routedDependencyChecks{protectionEnds: issued.Add(30 * time.Second)}, true)
	got = openWrtActivationWindow(issued, scheduled, issued.Add(28*time.Second))
	if got != 24*time.Second {
		t.Fatalf("fresh paired preparations should admit the full activation window: %s", got)
	}
}

func TestOpenWrtWithdrawalAdmitsBurstLandedLocalSamples(t *testing.T) {
	measured := time.Date(2026, 12, 5, 10, 49, 2, 721_471_227, time.UTC)
	const floor = 27 * time.Second
	// The readiness burst lands all three local observations about one second
	// after the shared measurement; the withdrawal floor must still admit.
	now := measured.Add(time.Second)
	var burst routedDependencyChecks
	for range 3 {
		horizon, _ := routeStageFreshness(measured.Format(time.RFC3339Nano), now)
		burst.add(routedDependencyChecks{localExpiresAt: horizon})
	}
	window := openWrtActivationWindow(now, 36*time.Second, burst.localExpiresAt)
	if window != 29*time.Second {
		t.Fatalf("burst-landed samples must keep the full remaining window: %s", window)
	}
	if code := routeStageWindowCode(now.Add(window), now, floor, true); code != "" {
		t.Fatalf("burst-landed samples must keep the withdrawal floor issuable: %q", code)
	}
	// The old serial handler chain spent the whole margin: the protect sample
	// landed 3.2s late, leaving the window below the floor again.
	serialNow := measured.Add(3500 * time.Millisecond)
	var serial routedDependencyChecks
	for _, age := range []time.Duration{time.Millisecond, time.Millisecond, 3200 * time.Millisecond} {
		horizon, _ := routeStageFreshness(serialNow.Add(-age).Format(time.RFC3339Nano), serialNow)
		serial.add(routedDependencyChecks{localExpiresAt: horizon})
	}
	serialWindow := openWrtActivationWindow(serialNow, 36*time.Second, serial.localExpiresAt)
	if code := routeStageWindowCode(serialNow.Add(serialWindow), serialNow, floor, true); code != domain.RouteStageLocalWindowInsufficient {
		t.Fatalf("a late serial sample must still lose the withdrawal window: %q", code)
	}
	// A partially landed burst (only the prepare samples fresh) must not issue
	// early either.
	partial := measured.Add(time.Second)
	var mixed routedDependencyChecks
	for _, age := range []time.Duration{time.Millisecond, time.Millisecond, 9 * time.Second} {
		horizon, _ := routeStageFreshness(partial.Add(-age).Format(time.RFC3339Nano), partial)
		mixed.add(routedDependencyChecks{localExpiresAt: horizon})
	}
	mixedWindow := openWrtActivationWindow(partial, 36*time.Second, mixed.localExpiresAt)
	if code := routeStageWindowCode(partial.Add(mixedWindow), partial, floor, true); code != domain.RouteStageLocalWindowInsufficient {
		t.Fatalf("partially landed samples must not issue early: %q", code)
	}
}
