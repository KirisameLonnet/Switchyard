//go:build !linux && !freebsd

package main

import (
	"errors"
	"io"
)

func runNodeEnroll(_ []string, _ io.Writer) error {
	return errors.New("node-enroll requires Linux, OpenWrt or OPNsense")
}
func runNodeEnrollmentAgent(_ []string) error {
	return errors.New("node-enrollment-agent requires Linux, OpenWrt or OPNsense")
}
