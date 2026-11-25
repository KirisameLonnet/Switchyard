//go:build !freebsd

package main

import (
	"errors"
	"io"
)

func runNodeOPNsenseInspect(_ []string, _ io.Writer) error {
	return errors.New("node-opnsense-inspect requires FreeBSD on OPNsense")
}
