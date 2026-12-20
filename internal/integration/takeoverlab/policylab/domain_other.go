//go:build !linux && !freebsd

package main

func runDomainCommand(command string, f map[string]string) (bool, error) {
	return false, nil
}
