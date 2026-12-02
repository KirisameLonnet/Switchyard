//go:build freebsd

package main

import (
	"context"
	"crypto/ed25519"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

func automaticEnrolledPolicySupported(domain.NodeEnrollmentPlatform) bool { return false }

func deriveEnrolledPolicyProfile(context.Context, string, localEnrollmentState, *v1.NodeCredential, domain.DevicePolicyTargetChallenge, ed25519.PrivateKey) (domain.SignedDevicePolicyTargetResult, error) {
	return domain.SignedDevicePolicyTargetResult{}, errEnrolledPolicyConfig
}

func bindDerivedPolicyCredential(localEnrollmentState, *v1.NodeCredential, *enrolledPolicyConfig) error {
	return errEnrolledPolicyConfig
}
