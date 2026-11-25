//go:build !unix

package main

import (
	"errors"
	"os"
)

// Fail closed where this command has no nonblocking, race-safe opener.
func openIntentFile(string) (*os.File, error) {
	return nil, errors.New("unsupported platform")
}

func openLocalRuleSource(*os.Root, string) (*os.File, error) {
	return nil, errors.New("unsupported platform")
}
