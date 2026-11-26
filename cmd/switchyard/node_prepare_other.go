//go:build !linux

package main

import (
	"errors"
	"io"
)

func runNodePrepare(_ []string, _ io.Writer) error {
	return errors.New("node-prepare requires Linux")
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

func runNodeRoutedPrepareReturn(_ []string, _ io.Writer) error {
	return errors.New("node-routed-prepare-return requires Linux")
}

func runNodeRoutedObservation(command string, _ []string, _ io.Writer) error {
	return errors.New(command + " is supported only on Linux")
}

func runNodeRoutedWatch(_ []string, _ io.Writer) error {
	return errors.New("node-routed-watch requires Linux")
}

func runNodeTakeover(_ []string, _ io.Writer) error {
	return errors.New("node-stage-takeover requires Linux")
}
