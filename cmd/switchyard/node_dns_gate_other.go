//go:build !linux

package main

import (
	"errors"
	"io"
)

func runNodeDNSGate(_ []string, _ io.Writer) error {
	return errors.New("the OpenWrt DNS gate requires a Linux node")
}
