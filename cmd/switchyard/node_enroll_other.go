//go:build !linux && !freebsd

package main

import (
	"crypto/tls"
	"errors"
	"io"
)

func runNodeEnroll(_ []string, _ io.Writer) error {
	return errors.New("node-enroll requires Linux, OpenWrt or OPNsense")
}
func runNodeEnrollmentAgent(_ []string) error {
	return errors.New("node-enrollment-agent requires Linux, OpenWrt or OPNsense")
}
func loadEnrollmentCertificate(string) (tls.Certificate, error) {
	return tls.Certificate{}, errors.New("enrollmentDirectory requires Linux, OpenWrt or OPNsense")
}
