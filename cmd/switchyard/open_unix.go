//go:build unix

package main

import (
	"os"

	"golang.org/x/sys/unix"
)

// Open before inspecting the descriptor, without blocking on a FIFO. This
// avoids relying on a path check that can race with a file replacement.
func openIntentFile(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}

func openLocalRuleSource(root *os.Root, path string) (*os.File, error) {
	return root.OpenFile(path, unix.O_RDONLY|unix.O_NONBLOCK, 0)
}
