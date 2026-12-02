//go:build freebsd

package main

import (
	"context"

	"switchyard/internal/platform/opnsense"
)

func ensureEnrollmentNativeActions(ctx context.Context, platform string) error {
	if platform != "opnsense" {
		return nil
	}
	return opnsense.InstallNativeActions(ctx)
}
