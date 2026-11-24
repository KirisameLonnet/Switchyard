//go:build !linux

package main

import (
	"errors"
	"io"
)

func runNodePrepare(_ []string, _ io.Writer) error {
	return errors.New("node-prepare requires Linux")
}

func runNodeApply(_ []string, _ io.Writer) error {
	return errors.New("node-apply requires Linux")
}
