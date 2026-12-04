//go:build linux || freebsd

package opnsense

import (
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestActivePFChecksReuseOnlyOneLockedReadPhase(t *testing.T) {
	lock, err := os.CreateTemp(t.TempDir(), "pf-journal")
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	native := activeRuleSet{root: "before-write", expanded: "before-write"}
	calls := 0
	read := func() (activeRuleSet, error) {
		calls++
		return native, nil
	}
	ctx := WithLockedPolicyReadback(t.Context(), lock)
	check := func(read func() (activeRuleSet, error), want string, wantCalls int) {
		t.Helper()
		pf, err := read()
		if err != nil || pf.root != want || calls != wantCalls {
			t.Fatalf("wanted state %q after %d reads, got %+v after %d reads: %v", want, wantCalls, pf, calls, err)
		}
	}
	before := activePFCheckReader(ctx, read)
	check(before, "before-write", 1)
	check(before, "before-write", 1)

	// The write path ends the earlier checking phase. Its post-write
	// readback always starts a new pair even under the same journal lock.
	native = activeRuleSet{root: "after-write", expanded: "after-write"}
	after := activePFCheckReader(ctx, read)
	check(after, "after-write", 2)
	check(after, "after-write", 2)

	// Node journal release closes the descriptor. Neither a retained reader
	// nor a new reader may return the observation made under that lock.
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	native = activeRuleSet{root: "after-release", expanded: "after-release"}
	check(after, "after-release", 3)
	check(activePFCheckReader(ctx, read), "after-release", 4)
}
