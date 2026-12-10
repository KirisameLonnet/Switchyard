//go:build !linux

package main

import (
	"errors"
	"io"
)

func runNodePrepare(_ []string, _ io.Writer) error {
	return errors.New("node-prepare requires Linux")
}

func runNodeBindingApply(_ []string, _ io.Writer) error {
	return errors.New("node-binding-apply requires Linux")
}

func runNodeBindingWatch(_ []string, _ io.Writer) error {
	return errors.New("node-binding-watch requires Linux")
}

func runNodeLinuxInventory(_ []string, _ io.Writer) error {
	return errors.New("node-linux-inventory requires Linux")
}

func runNodeOperation(command string, _ []string, _ io.Writer) error {
	return errors.New(command + " requires Linux")
}

func runNodeRouteInspect(_ []string, _ io.Writer) error {
	return errors.New("node-route-inspect requires Linux")
}

func runNodeWireGuardInspect(_ []string, _ io.Writer) error {
	return errors.New("node-wireguard-inspect requires Linux")
}

func runNodeRoutedOperation(command string, _ []string, _ io.Writer) error {
	return errors.New(command + " requires Linux")
}

func runNodeRoutedPrepareStage(command string, _ []string, _ io.Writer) error {
	return errors.New(command + " requires Linux")
}

func runNodeRoutedFollowStages(_ []string, _ io.Writer) error {
	return errors.New("node-routed-follow-stages requires Linux")
}

func runNodeRoutedRecoverActivation(_ []string, _ io.Writer) error {
	return errors.New("node-routed-recover-activation requires Linux")
}

func runNodeRoutedRestoreOffline(_ []string, _ io.Writer) error {
	return errors.New("node-routed-restore-offline requires Linux")
}

func runNodeRoutedChangeGuard(_ []string, _ io.Writer) error {
	return errors.New("node-routed-change-guard requires Linux")
}

func runNodeRoutedObservation(command string, _ []string, _ io.Writer) error {
	return errors.New(command + " is supported only on Linux")
}

func runNodeRoutedWatch(_ []string, _ io.Writer) error {
	return errors.New("node-routed-watch requires Linux")
}

func runNodeEgressSwitchWatch(_ []string, _ io.Writer) error {
	return errors.New("node-egress-switch-watch requires Linux")
}

func runNodeEgressShadow(_ []string, _ io.Writer) error {
	return errors.New("node-egress-shadow requires Linux")
}

func runNodeTakeover(_ []string, _ io.Writer) error {
	return errors.New("node-stage-takeover requires Linux")
}
