//go:build !linux && !freebsd

package main

import "errors"

func runNodeCommand(command string, _ map[string]string) error {
	return errors.New("command " + command + " is not available on this platform")
}
