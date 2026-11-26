//go:build !linux

package main

import (
	"errors"
	"io"
)

func runNodeOpenWrtInspect(_ []string, _ io.Writer) error {
	return errors.New("node-openwrt-inspect requires OpenWrt")
}

func runNodeOpenWrtPrepare(_ []string, _ io.Writer) error {
	return errors.New("node-openwrt-prepare requires OpenWrt")
}
