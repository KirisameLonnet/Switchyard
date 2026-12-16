package siteconflict

import (
	"sync"

	"switchyard/internal/sitereplication"
)

// EventLog keeps the most recent replication events for the console. The
// replicator reports events to a sink and keeps none itself.
type EventLog struct {
	mu     sync.Mutex
	events []sitereplication.Event
	limit  int
}

// NewEventLog keeps at most limit events (default 100).
func NewEventLog(limit int) *EventLog {
	if limit <= 0 {
		limit = 100
	}
	return &EventLog{limit: limit}
}

// Record stores one event and never blocks.
func (l *EventLog) Record(e sitereplication.Event) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, e)
	if len(l.events) > l.limit {
		l.events = append(l.events[:0], l.events[len(l.events)-l.limit:]...)
	}
}

// Recent returns up to n events, newest first.
func (l *EventLog) Recent(n int) []sitereplication.Event {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]sitereplication.Event, 0, min(n, len(l.events)))
	for i := len(l.events) - 1; i >= 0 && len(out) < n; i-- {
		out = append(out, l.events[i])
	}
	return out
}
