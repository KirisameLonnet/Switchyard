//go:build !linux && !freebsd

package main

import (
	"errors"
	"io"
)

func runNodeRouteRecovery(_ string, _ []string, _ io.Writer) error {
	return errors.New("route recovery inspection requires Linux or FreeBSD on OPNsense")
}
