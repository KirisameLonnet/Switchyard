package opnsense

import (
	"context"
	"os"
)

type policyReadbackLockKey struct{}

// WithLockedPolicyReadback supplies the caller's held native journal lock.
// An observation may reuse an active rule set only inside its own read-only
// checks. The context never owns an observation and is safe across writes.
func WithLockedPolicyReadback(ctx context.Context, lock *os.File) context.Context {
	return context.WithValue(ctx, policyReadbackLockKey{}, lock)
}

// The descriptor check only detects a closed journal. The caller holds the
// flock for the entire adjacent read pair and releases it by closing this
// descriptor. Never carry a reader across a lock boundary or a native write.
func policyReadbackLocked(ctx context.Context) bool {
	lock, _ := ctx.Value(policyReadbackLockKey{}).(*os.File)
	if lock == nil {
		return false
	}
	_, err := lock.Stat()
	return err == nil
}

// activePFCheckReader is created anew for each pair of adjacent read-only
// checks. A separate observation after any write must obtain its own reader.
func activePFCheckReader(ctx context.Context, read func() (activeRuleSet, error)) func() (activeRuleSet, error) {
	if !policyReadbackLocked(ctx) {
		return read
	}
	var snapshot *activeRuleSet
	return func() (activeRuleSet, error) {
		if !policyReadbackLocked(ctx) {
			snapshot = nil
			return read()
		}
		if snapshot != nil {
			return *snapshot, nil
		}
		state, err := read()
		if err == nil {
			snapshot = &state
		}
		return state, err
	}
}
