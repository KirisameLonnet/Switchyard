package opnsense

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func TestActivePFObservationPreservesSafeCommandResults(t *testing.T) {
	args := [][]string{{"-s", "info"}, {"-P", "-s", "rules"}, {"-P", "-a", "*", "-s", "rules"}}
	for failed := range args {
		result, err := readActivePF(func(argv ...string) (string, string, error) {
			i := slices.IndexFunc(args, func(want []string) bool { return slices.Equal(argv, want) })
			if i < 0 || i > failed {
				t.Fatalf("unexpected PF command %v", argv)
			}
			if i == failed {
				return "", "/private/contents: Device busy", errors.Join(context.DeadlineExceeded, errors.New("internal detail"))
			}
			if i == 0 {
				return "Status: Enabled", "", nil
			}
			return "block all", "", nil
		})
		var failure *ActivePFError
		if result.root != "" || !errors.As(err, &failure) || !errors.Is(err, ErrScopedRule) ||
			!errors.Is(err, ErrActivePF) || !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrScopedConfig) {
			t.Fatalf("wanted active-only diagnostic, got %v", err)
		}
		for i, sample := range failure.Diagnostics {
			switch {
			case i < failed && (sample.Result != "ok" || sample.Stderr != "empty"):
				t.Fatalf("lost earlier command result: %+v", sample)
			case i == failed && (sample.Result != "timeout" || sample.Stderr != "device-busy"):
				t.Fatalf("lost failed command: %+v", sample)
			case i > failed && sample.Result != "":
				t.Fatalf("recorded an unexecuted command: %+v", sample)
			}
		}
		summary := domain.OPNsenseActivationFailureSummary(domain.OPNsenseActivationActivePF) + failure.Diagnostics.String()
		if !domain.ValidActivationFailureSummary("opnsense", domain.OPNsenseActivationActivePF, summary) ||
			strings.Contains(err.Error(), "private") || strings.Contains(summary, "private") {
			t.Fatalf("unsafe or invalid PF diagnostic: %v", err)
		}
	}
}

func TestActivePFSnapshotsCompareRulesWithoutTiming(t *testing.T) {
	run := func(args ...string) (string, string, error) {
		if slices.Equal(args, []string{"-s", "info"}) {
			return "Status: Enabled", "", nil
		}
		return "block all", "", nil
	}
	current, err := readActivePF(run)
	if err != nil {
		t.Fatal(err)
	}
	earlier := current
	earlier.diagnostics[0].Millis++
	if !current.sameRules(earlier) || current.diagnostics[2].Result != "ok" {
		t.Fatal("timing was confused with rule drift")
	}
	earlier.expanded = "pass all"
	if current.sameRules(earlier) {
		t.Fatal("changed PF rules were accepted")
	}
}
