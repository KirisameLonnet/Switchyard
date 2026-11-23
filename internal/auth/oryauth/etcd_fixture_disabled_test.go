//go:build !switchyard_isolated_test

package oryauth

import "testing"

func isolatedEtcdRelease(_ *testing.T, _ *Authenticator, _, _ string) func() { return func() {} }
