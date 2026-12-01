//go:build !freebsd

package main

import (
	"errors"
	"io"
)

func runNodeOPNsenseInspect(_ []string, _ io.Writer) error {
	return errors.New("node-opnsense-inspect requires FreeBSD on OPNsense")
}

func runNodeOPNsenseInventory(_ []string, _ io.Writer) error {
	return errors.New("node-opnsense-inventory requires FreeBSD on OPNsense")
}

func runNodeOPNsensePrepare(_ []string, _ io.Writer) error {
	return errors.New("node-opnsense-prepare requires FreeBSD on OPNsense")
}

func runNodeOPNsensePrepareStage(command string, _ []string, _ io.Writer) error {
	return errors.New(command + " requires FreeBSD on OPNsense")
}

func runNodeOPNsenseFollowStages(_ []string, _ io.Writer) error {
	return errors.New("node-opnsense-follow-stages requires FreeBSD on OPNsense")
}

func runNodeOPNsenseChangeGuard(_ []string, _ io.Writer) error {
	return errors.New("node-opnsense-change-guard requires FreeBSD on OPNsense")
}

func runNodeOPNsenseApply(_ []string, _ io.Writer) error {
	return errors.New("node-opnsense-apply requires FreeBSD on OPNsense")
}

func runNodeOPNsenseWatch(_ []string, _ io.Writer) error {
	return errors.New("node-opnsense-watch requires FreeBSD on OPNsense")
}

func runNodeOPNsenseFollow(_ []string, _ io.Writer) error {
	return errors.New("node-opnsense-follow requires FreeBSD on OPNsense")
}

func runNodeOPNsenseObserve(_ []string, _ io.Writer) error {
	return errors.New("node-opnsense-observe requires FreeBSD on OPNsense")
}

func runNodeOPNsensePolicy(_ []string, _ io.Writer) error {
	return errors.New("node-opnsense-policy requires OPNsense")
}
