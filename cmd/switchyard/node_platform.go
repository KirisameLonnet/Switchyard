package main

import (
	"errors"
	"os"
)

var errOpenWrtNativeRequired = errors.New("unsupported-capability: OpenWrt requires native UCI, netifd and fw4 installation")

func checkNodePlatform(command string) error {
	switch command {
	case "node-prepare", "node-apply", "node-stage-takeover", "node-linux-inventory",
		"node-routed-prepare", "node-routed-prepare-egress", "node-routed-prepare-return",
		"node-routed-protect-ingress", "node-routed-activate-ingress", "node-routed-follow-stages",
		"node-routed-recover-activation",
		"node-routed-change-guard",
		"node-routed-apply", "node-routed-watch", "node-routed-resume":
		// Detect the installed platform locally. An old artefact or a
		// submitted capability snapshot cannot enable the Linux writer here.
		if _, err := os.Lstat("/etc/openwrt_release"); !errors.Is(err, os.ErrNotExist) {
			return errOpenWrtNativeRequired
		}
	}
	return nil
}
