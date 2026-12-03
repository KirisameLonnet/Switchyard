package opnsense

import (
	"context"
	"errors"
	"strings"
	"time"

	"switchyard/internal/domain"
)

var (
	ErrScopedRule   = errors.New("OPNsense scoped rule or active PF observation could not be verified")
	ErrScopedConfig = errors.New("OPNsense scoped rule configuration differs from the candidate")
	ErrActivePF     = errors.New("OPNsense active PF observation could not be verified")
)

type ActivePFError struct {
	Diagnostics domain.PFReadbackDiagnostics
	cause       error
}

func (e *ActivePFError) Error() string { return ErrActivePF.Error() + e.Diagnostics.String() }
func (e *ActivePFError) Unwrap() error { return errors.Join(ErrScopedRule, ErrActivePF, e.cause) }

type activeRuleSet struct {
	root, expanded string
	diagnostics    domain.PFReadbackDiagnostics
}

func (a activeRuleSet) sameRules(b activeRuleSet) bool {
	return a.root == b.root && a.expanded == b.expanded
}

func (a activeRuleSet) mismatch() error {
	return &ActivePFError{Diagnostics: a.diagnostics}
}

func readActivePF(run func(...string) (string, string, error)) (activeRuleSet, error) {
	var active activeRuleSet
	commands := [...]struct {
		args  []string
		valid func(string) bool
	}{
		{[]string{"-s", "info"}, func(s string) bool { return strings.HasPrefix(s, "Status: Enabled") }},
		{[]string{"-P", "-s", "rules"}, nonemptyPFOutput},
		{[]string{"-P", "-a", "*", "-s", "rules"}, nonemptyPFOutput},
	}
	values := [3]string{}
	for i, command := range commands {
		start := time.Now()
		out, stderr, err := run(command.args...)
		sample := domain.PFCommandDiagnostic{
			Millis: uint32(min(time.Since(start).Milliseconds(), 999999)), Stderr: pfStderrCategory(stderr), Result: "ok",
		}
		switch {
		case errors.Is(err, context.DeadlineExceeded):
			sample.Result = "timeout"
		case errors.Is(err, context.Canceled):
			sample.Result = "canceled"
		case err != nil:
			sample.Result = "exit"
		case !command.valid(out):
			sample.Result = "unexpected-output"
		}
		active.diagnostics[i] = sample
		if sample.Result != "ok" {
			return activeRuleSet{}, &ActivePFError{Diagnostics: active.diagnostics, cause: err}
		}
		values[i] = out
	}
	active.root, active.expanded = values[1], values[2]
	return active, nil
}

func nonemptyPFOutput(output string) bool { return output != "" }

func pfStderrCategory(stderr string) string {
	stderr = strings.ToLower(strings.TrimSpace(stderr))
	switch {
	case stderr == "":
		return "empty"
	case strings.Contains(stderr, "permission denied"), strings.Contains(stderr, "operation not permitted"):
		return "permission"
	case strings.Contains(stderr, "device busy"), strings.Contains(stderr, "resource busy"):
		return "device-busy"
	case strings.Contains(stderr, "no such file"), strings.Contains(stderr, "device not configured"):
		return "unavailable"
	case strings.Contains(stderr, "invalid argument"):
		return "invalid"
	default:
		return "other"
	}
}
