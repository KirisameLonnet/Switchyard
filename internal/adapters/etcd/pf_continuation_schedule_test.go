package etcd

import (
	"errors"
	"testing"
	"time"

	"switchyard/internal/domain"
)

func TestPFContinuationProtectionWaitsForExactFreshPeerSample(t *testing.T) {
	now := time.Date(2026, 12, 4, 10, 23, 0, 0, time.UTC)
	local := routedDependencyChecks{
		localPreparationReadyAt: now.Add(-3 * time.Second), localPreparationReadyRevision: 80,
		expiresAt: now.Add(27 * time.Second),
	}
	peer := routedDependencyChecks{
		peerActivationObservedAt: now.Add(-time.Second), peerActivationReportRevision: 85,
		expiresAt: now.Add(29 * time.Second),
	}
	for _, tc := range []struct {
		name   string
		mutate func(*routedDependencyChecks, *routedDependencyChecks)
		want   error
	}{
		{name: "new exact peer sample allows a 30 second native hold"},
		{name: "previous peer sample cannot start protection", mutate: func(_, p *routedDependencyChecks) {
			p.peerActivationReportRevision = local.localPreparationReadyRevision - 1
		}, want: domain.ErrPFRetainedPeerNotReady},
		{name: "short observation horizon does not start protection", mutate: func(_, p *routedDependencyChecks) {
			p.expiresAt = now.Add(minPFContinuationReadyWindow - time.Millisecond)
		}, want: domain.ErrPFRetainedPeerNotReady},
		{name: "exact observation horizon succeeds", mutate: func(_, p *routedDependencyChecks) {
			p.expiresAt = now.Add(minPFContinuationReadyWindow)
		}},
		{name: "expired local preparation cannot start protection", mutate: func(l, _ *routedDependencyChecks) {
			l.expiresAt = now
		}, want: ErrRoutedDependency},
		{name: "missing peer sample reports timeout after three cycles", mutate: func(l, p *routedDependencyChecks) {
			l.localPreparationReadyAt = now.Add(-3 * domain.EnrolledRouteStagePollInterval)
			*p = routedDependencyChecks{}
		}, want: domain.ErrPFPeerRefreshTimeout},
		{name: "missing peer sample waits before three cycles", mutate: func(l, p *routedDependencyChecks) {
			l.localPreparationReadyAt = now.Add(-3*domain.EnrolledRouteStagePollInterval + time.Millisecond)
			*p = routedDependencyChecks{}
		}, want: domain.ErrPFRetainedPeerNotReady},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, p := local, peer
			if tc.mutate != nil {
				tc.mutate(&l, &p)
			}
			window, err := pfContinuationProtectionWindow(now, 90*time.Second, l, p, false)
			if !errors.Is(err, tc.want) {
				t.Fatalf("decision = %v, want %v", err, tc.want)
			}
			if err == nil && window != 30*time.Second {
				t.Fatalf("PF native hold = %s, want 30s", window)
			}
		})
	}
	if window, err := pfContinuationProtectionWindow(now, 20*time.Second, local, peer, false); err != nil || window != 20*time.Second {
		t.Fatalf("a caller's shorter window must be respected: %s %v", window, err)
	}
	// A withdrawal needs 27s of the hold for the terminal's activation.
	if window, err := pfContinuationProtectionWindow(now, 90*time.Second, local, peer, true); err != nil || window != 45*time.Second {
		t.Fatalf("withdrawing PF native hold = %s %v, want 45s", window, err)
	}
	if window, err := pfContinuationProtectionWindow(now, 40*time.Second, local, peer, true); err != nil || window != 40*time.Second {
		t.Fatalf("a caller's shorter withdrawal window must be respected: %s %v", window, err)
	}
}
