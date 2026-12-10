//go:build linux

// Package shadowmode carries the one process-wide native write gate. A node that
// runs in shadow mode must observe only; every nftables, RPDB, UCI, configd and
// DNS write is refused here, before any native call, so no caller needs to
// remember to check the mode itself.
package shadowmode

import (
	"errors"
	"sync/atomic"

	"switchyard/internal/domain"
)

var ErrShadowWrite = errors.New("shadow mode refuses every native write")

// state is monotonic for the process: a node never leaves shadow mode at runtime,
// because leaving it would let a shadow run start writing underneath a report that
// already described the state as observed.
var (
	state atomic.Value
	// shadowed records that the node has run in shadow mode. Once set, the node
	// never stores active again, so a shadow run can never start writing
	// underneath a report that already described the state as observed.
	shadowed atomic.Bool
)

func init() { state.Store(domain.ShadowModeActive) }

// Set records the node's mode once at start-up. A node never leaves shadow
// mode at runtime, because leaving it would let a shadow run start writing
// underneath a report that already described the state as observed.
func Set(mode domain.ShadowMode) error {
	if !mode.Valid() || mode != domain.ShadowModeShadow && shadowed.Load() {
		return ErrShadowWrite
	}
	if mode == domain.ShadowModeShadow {
		shadowed.Store(true)
	}
	state.Store(mode)
	return nil
}

// ResetForTest returns the gate to its start-up active state. Only tests call it:
// a running node never does, so the monotonic rule still holds in production.
func ResetForTest() {
	shadowed.Store(false)
	state.Store(domain.ShadowModeActive)
}

// Load returns the current mode.
func Load() domain.ShadowMode {
	mode, _ := state.Load().(domain.ShadowMode)
	if mode == "" {
		return domain.ShadowModeActive
	}
	return mode
}

// Write refuses a native write in shadow mode. It is the single inlet every
// platform write uses.
func Write() error {
	if Load() == domain.ShadowModeShadow {
		return ErrShadowWrite
	}
	return nil
}

// Guard refuses a write when shadow is requested, whatever the process mode, so a
// caller cannot opt into a write by passing a different mode.
func Guard(mode domain.ShadowMode) error {
	if !mode.Valid() || mode == domain.ShadowModeShadow {
		return ErrShadowWrite
	}
	return Write()
}
