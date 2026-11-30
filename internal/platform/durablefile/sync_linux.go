//go:build linux

package durablefile

import "golang.org/x/sys/unix"

// Sync waits for the file's data and metadata to reach stable storage.
func Sync(fd int) error { return unix.Fsync(fd) }
