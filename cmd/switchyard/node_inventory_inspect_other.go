//go:build !linux && !freebsd

package main

import (
	"errors"
	"io"
)

func runNodeInventoryInspect(_ []string, _ io.Writer) error {
	return errors.New("node-inventory-inspect requires Linux, OpenWrt or OPNsense")
}
