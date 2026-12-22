//go:build linux

package agent

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"switchyard/internal/domain"
	"switchyard/internal/platform/openwrt"
)

func TestDNSGateVerifierRulesDigestAndCrossBootRecord(t *testing.T) {
	expectedRules := openwrt.FW4RoutedInstallationObservation{
		ForwardDigest:        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		ClassifierDigest:     "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		DefinitionsDigest:    "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
		ForwardJumpDigest:    "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
		ClassifierJumpDigest: "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
	}
	record := openWrtPolicyRecord{
		Phase: "verified",
		// Simulate a verified policy record written during an earlier boot.
		BootID: "11111111-1111-4111-8111-111111111111",
		Permit: domain.InitialBlockPermit{OperationID: "op-1", PlanHash: "plan-1", TargetRevision: 4},
		Result: &OpenWrtRoutedResult{Rules: expectedRules},
	}

	var mode atomic.Int32
	v := &dnsGateVerifier{
		parentCtx: t.Context(),
		observe: func(context.Context, openwrt.PolicyPreparation) (openwrt.FW4RoutedInstallationObservation, error) {
			switch mode.Load() {
			case 0:
				return expectedRules, nil
			case 1:
				return openwrt.FW4RoutedInstallationObservation{}, openwrt.ErrChanged
			default:
				changed := expectedRules
				changed.ForwardDigest = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
				return changed, nil
			}
		},
	}

	if err := v.check(t.Context(), record); err != nil {
		t.Fatalf("expected verified record with matching live rules to succeed across reboot, got %v", err)
	}
	if !v.isValid() {
		t.Fatal("expected verifier cache to be valid after successful observation")
	}

	// Transient double-read race keeps the fresh cache alive.
	mode.Store(1)
	if err := v.refresh(t.Context(), record, true); !errors.Is(err, openwrt.ErrChanged) {
		t.Fatalf("expected ErrChanged on transient race, got %v", err)
	}
	if !v.isValid() {
		t.Fatal("expected transient ErrChanged not to invalidate a fresh verification")
	}

	// Live rules digest mismatch must immediately fail closed.
	mode.Store(2)
	if err := v.refresh(t.Context(), record, true); !errors.Is(err, openwrt.ErrFW4RoutedReadback) {
		t.Fatalf("expected ErrFW4RoutedReadback on mismatched rules digest, got %v", err)
	}
	if v.isValid() {
		t.Fatal("expected rules digest mismatch to fail closed immediately")
	}
}
