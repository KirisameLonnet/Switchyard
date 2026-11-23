//go:build unix

package main

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

var errFIFOAccepted = errors.New("FIFO accepted or output produced")

func TestFIFORejectedWithoutBlocking(t *testing.T) {
	path := filepath.Join(t.TempDir(), "intent-fifo")
	if err := unix.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		var out bytes.Buffer
		err := run(args(path), &out)
		if err == nil || out.Len() != 0 {
			done <- errFIFOAccepted
			return
		}
		done <- nil
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("opening FIFO blocked")
	}
}

func TestDiffFIFORejectedWithoutBlocking(t *testing.T) {
	path := filepath.Join(t.TempDir(), "diff-fifo")
	if err := unix.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	base := fileWith(t, fixture)
	done := make(chan error, 1)
	go func() {
		var out bytes.Buffer
		if err := run(diffArgs(base, path), &out); err == nil || out.Len() != 0 {
			done <- errFIFOAccepted
			return
		}
		done <- nil
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("opening diff FIFO blocked")
	}
}
