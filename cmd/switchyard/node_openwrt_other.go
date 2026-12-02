//go:build !linux

package main

import (
	"errors"
	"io"
)

func runNodeOpenWrtInspect(_ []string, _ io.Writer) error {
	return errors.New("node-openwrt-inspect requires OpenWrt")
}

func runNodeOpenWrtInventory(_ []string, _ io.Writer) error {
	return errors.New("node-openwrt-inventory requires OpenWrt")
}

func runNodeOpenWrtPrepare(_ []string, _ io.Writer) error {
	return errors.New("node-openwrt-prepare requires OpenWrt")
}

func runNodeOpenWrtApply(_ []string, _ io.Writer) error {
	return errors.New("node-openwrt-apply requires OpenWrt")
}

func runNodeOpenWrtWatch(_ []string, _ io.Writer) error {
	return errors.New("node-openwrt-watch requires OpenWrt")
}

func runNodeOpenWrtFollow(_ []string, _ io.Writer) error {
	return errors.New("OpenWrt policy follower requires Linux")
}

func runNodeOpenWrtLeasePrepare(_ []string, _ io.Writer) error {
	return errors.New("node-openwrt-lease-prepare requires OpenWrt")
}
