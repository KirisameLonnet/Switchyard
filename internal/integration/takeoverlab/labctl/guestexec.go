//go:build linux

package main

import (
	"fmt"
	"io"
	"time"
)

// guestExec runs the POSIX script read from in on a guest node's serial console
// and prints what it wrote. Verification scripts use it to drive the firmware's
// own tools; it changes nothing by itself.
func guestExec(t *Topology, node string, in io.Reader, out io.Writer) error {
	g := guestFor(t, node)
	if g == nil {
		return fmt.Errorf("node %q is not a guest", node)
	}
	script, err := io.ReadAll(io.LimitReader(in, 1<<20))
	if err != nil {
		return err
	}
	text, err := guestShell(t, *g, string(script), 10*time.Minute)
	fmt.Fprintln(out, text)
	return err
}
