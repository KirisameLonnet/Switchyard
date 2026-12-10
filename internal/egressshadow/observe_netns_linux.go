//go:build linux

package egressshadow

import (
	"context"
	"errors"
	"fmt"
	"runtime"

	"golang.org/x/sys/unix"

	"switchyard/internal/domain"
)

// ObserveProbeInNamespace measures one flow inside the network namespace whose
// handle is the given path, conventionally /run/netns/<name>. The read happens
// on a locked thread that is switched into the namespace and restored
// afterwards, so a lookup never lands in the wrong namespace.
func ObserveProbeInNamespace(namespacePath string, probe Probe, resolve EgressResolver) (domain.ShadowActualEgress, error) {
	if namespacePath == "" || probe.Device == "" || resolve == nil {
		return domain.ShadowActualEgress{}, ErrNativeProbe
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	target, err := unix.Open(namespacePath, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return domain.ShadowActualEgress{}, fmt.Errorf("%w: %v", ErrNativeProbe, err)
	}
	defer unix.Close(target)
	current, err := unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return domain.ShadowActualEgress{}, fmt.Errorf("%w: %v", ErrNativeProbe, err)
	}
	defer unix.Close(current)
	if err := unix.Setns(target, unix.CLONE_NEWNET); err != nil {
		return domain.ShadowActualEgress{}, fmt.Errorf("%w: %v", ErrNativeProbe, err)
	}
	measured, measureErr := ObserveProbe(context.WithoutCancel(context.Background()), probe, resolve)
	// Restoring the original namespace must succeed: a thread left in the wrong
	// namespace would make every later read ambiguous.
	if err := unix.Setns(current, unix.CLONE_NEWNET); err != nil {
		return domain.ShadowActualEgress{}, errors.Join(fmt.Errorf("%w: restore namespace: %v", ErrNativeProbe, err), measureErr)
	}
	return measured, measureErr
}
