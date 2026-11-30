//go:build !linux && !freebsd

package main

import (
	"errors"
	"io"
)

func runNodeRouteTakeover(_ string, _ []string, _ io.Writer) error {
	return errors.New("route takeover requires Linux or FreeBSD on OPNsense")
}
