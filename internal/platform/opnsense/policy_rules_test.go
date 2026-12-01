package opnsense

import (
	"errors"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func TestPolicyUnmanagedFingerprintPreservesActualTableMembershipAndOrder(t *testing.T) {
	program := domain.OPNsensePolicyProgram{Rules: []domain.OPNsensePolicyRule{{UUID: "owned"}}}
	before := "block drop in log inet from <__automatic_a12f_0> to any\npass in quick on wg0 inet all keep state\n"
	after := strings.ReplaceAll(before, "__automatic_a12f_0", "__automatic_b34e_1") + "block drop in quick inet all label \"owned\"\n"
	read := func(string) (string, error) { return "10.67.1.1\n10.65.0.2/32\n", nil }
	a, err := policyUnmanagedFingerprintWithTables(before, program, program, nil, read)
	if err != nil {
		t.Fatal(err)
	}
	b, err := policyUnmanagedFingerprintWithTables(after, program, program, nil, func(string) (string, error) { return "10.65.0.2\n10.67.1.1/32\n", nil })
	if err != nil || a != b {
		t.Fatal("optimizer table renaming changed semantics", err)
	}
	for name, read := range map[string]func(string) (string, error){
		"changed": func(string) (string, error) { return "10.67.1.9\n10.65.0.2\n", nil },
		"missing": func(string) (string, error) { return "", errors.New("missing table") },
		"invalid": func(string) (string, error) { return "!10.67.1.1", nil },
		"empty":   func(string) (string, error) { return "", nil },
	} {
		b, err := policyUnmanagedFingerprintWithTables(after, program, program, nil, read)
		if err == nil && b == a {
			t.Fatal("unowned table change was ignored", name)
		}
	}
	for _, changed := range []string{strings.ReplaceAll(before, "pass in quick", "block in quick"), strings.ReplaceAll(before, "on wg0", "on wg1"), "pass in quick on wg0 inet all keep state\n" + strings.Split(before, "\n")[0] + "\n"} {
		b, err := policyUnmanagedFingerprintWithTables(changed, program, program, nil, read)
		if err == nil && b == a {
			t.Fatal("unowned rule or rule order change was ignored")
		}
	}
}
