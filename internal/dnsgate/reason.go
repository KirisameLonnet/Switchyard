package dnsgate

import (
	"context"
	"errors"
	"sync"
	"time"
)

// Reason classifies why the gate refused a query or connection. The set is
// fixed so that observers can aggregate and rate limit by it.
type Reason string

const (
	ReasonOverload        Reason = "overload"
	ReasonTCPLimit        Reason = "tcp-limit"
	ReasonRequestInvalid  Reason = "request-invalid"
	ReasonMisconfigured   Reason = "misconfigured"
	ReasonBegin           Reason = "begin"
	ReasonBeginJournal    Reason = "begin-journal"
	ReasonBeginPolicy     Reason = "begin-policy"
	ReasonBeginSource     Reason = "begin-source"
	ReasonVerify          Reason = "verify"
	ReasonVerifyJournal   Reason = "verify-journal"
	ReasonVerifyPhase     Reason = "verify-phase"
	ReasonMatch           Reason = "match"
	ReasonResponseInvalid Reason = "response-invalid"
	ReasonAnswerChain     Reason = "answer-chain"
	ReasonAliasUnprotect  Reason = "alias-unprotected"
	ReasonProtectedType   Reason = "protected-type"
	ReasonAdmit           Reason = "admit"
	ReasonExpired         Reason = "expired"
	ReasonPack            Reason = "pack"
)

// Rejection lets Gate.Begin and Session.Verify name why they refused.
type Rejection struct {
	Reason Reason
	Err    error
}

func (r *Rejection) Error() string { return string(r.Reason) + ": " + r.Err.Error() }
func (r *Rejection) Unwrap() error { return r.Err }

func rejectionReason(err error, fallback Reason) Reason {
	var rejection *Rejection
	if errors.As(err, &rejection) {
		return rejection.Reason
	}
	return fallback
}

func (g Gate) reject(ctx context.Context, reason Reason, err error) {
	if g.OnReject != nil {
		g.OnReject(ctx, reason, err)
	}
}

// LogLimiter lets one event per reason through each interval and counts all of
// them. The zero value is not usable; use NewLogLimiter.
type LogLimiter struct {
	interval time.Duration
	now      func() time.Time
	mu       sync.Mutex
	seen     map[Reason]*logState
}

type logState struct {
	total uint64
	next  time.Time
}

func NewLogLimiter(interval time.Duration) *LogLimiter {
	return &LogLimiter{interval: interval, now: time.Now, seen: map[Reason]*logState{}}
}

// Observe counts one event and reports the running total of its reason and
// whether it should be logged now.
func (l *LogLimiter) Observe(reason Reason) (uint64, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	state := l.seen[reason]
	if state == nil {
		state = &logState{}
		l.seen[reason] = state
	}
	state.total++
	now := l.now()
	if now.Before(state.next) {
		return state.total, false
	}
	state.next = now.Add(l.interval)
	return state.total, true
}
