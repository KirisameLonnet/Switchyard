package rulesourcerefresh

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"switchyard/internal/domain"
	"switchyard/internal/observability"
)

// Leader serializes the periodic fetch loop across control-plane replicas.
// The etcd lease adapter implements it; tests supply an in-memory equivalent.
type Leader interface {
	TryLead(context.Context) (bool, error)
}

// Scheduler fetches due targets only while it holds leadership. Due times come
// from the persisted last attempt, so a replica taking over continues the
// operator's configured cadence instead of restarting every interval.
type Scheduler struct {
	service *Service
	targets []Target
	leader  Leader
	poll    time.Duration
}

func NewScheduler(service *Service, targets []Target, leader Leader, poll time.Duration) (*Scheduler, error) {
	if service == nil || leader == nil || len(targets) == 0 || poll < time.Second || poll > time.Minute {
		return nil, ErrTargetInvalid
	}
	seen := make(map[domain.RuleSourceRefreshScope]bool, len(targets))
	for _, target := range targets {
		if !target.Valid() || seen[target.Scope()] {
			return nil, ErrTargetInvalid
		}
		seen[target.Scope()] = true
	}
	return &Scheduler{service: service, targets: append([]Target(nil), targets...), leader: leader, poll: poll}, nil
}

// Run executes one cycle immediately, then on the poll interval until ctx ends.
func (s *Scheduler) Run(ctx context.Context) {
	if s == nil {
		return
	}
	s.cycle(ctx)
	ticker := time.NewTicker(s.poll)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.cycle(ctx)
		}
	}
}

// cycle performs at most one fetch per due target. A lost lease stops the
// whole cycle, so a deposed replica cannot keep fetching.
func (s *Scheduler) cycle(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	leader, err := s.leader.TryLead(ctx)
	if err != nil {
		observability.Event("rule-source-refresh", domain.RuleSourceRefreshBusy)
		slog.Warn("rule source refresh leadership is unavailable")
		return
	}
	if !leader {
		return
	}
	now := s.service.stamp()
	for _, target := range s.targets {
		if ctx.Err() != nil {
			return
		}
		// Re-check before each fetch: a replica that loses the lease must not
		// keep downloading while another replica has taken over.
		if leader, err := s.leader.TryLead(ctx); err != nil || !leader {
			return
		}
		record, err := s.service.Status(ctx, target.Scope())
		if err != nil {
			observability.Event("rule-source-refresh", domain.RuleSourceRefreshBusy)
			continue
		}
		if !due(record, target, now) {
			continue
		}
		iteration, cancel := context.WithTimeout(ctx, min(target.Interval, 90*time.Second))
		_, err = s.service.Refresh(iteration, target)
		cancel()
		if err != nil && !errors.Is(err, ErrFetchRejected) && !errors.Is(err, ErrSourceUnregistered) {
			observability.Event("rule-source-refresh", domain.RuleSourceRefreshBusy)
			slog.Warn("rule source refresh failed", "tenant", target.TenantID, "source", target.SourceID)
		}
	}
}

func due(record domain.RuleSourceRefreshRecord, target Target, now time.Time) bool {
	if record.LastAttempt == nil {
		return true
	}
	at, err := time.Parse(time.RFC3339, record.LastAttempt.At)
	if err != nil {
		return true
	}
	return !now.Before(at.Add(target.Interval))
}
