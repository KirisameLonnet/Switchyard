package compiler

import (
	"errors"
	"slices"
	"testing"

	"switchyard/internal/domain"
)

func TestHostDependenciesIncludeTransitiveFences(t *testing.T) {
	build := func(node string, requires ...LinuxHostScope) LinuxHostNativePlan {
		return LinuxHostNativePlan{Program: domain.LinuxRoutedProgram{NodeID: node, NamespaceID: "namespace"}, PrerequisiteScopes: requires}
	}
	transit := build("transit")
	exit := build("exit")
	transit.PrerequisiteScopes = []LinuxHostScope{exit.scope()}
	ingress := build("ingress", transit.scope())
	plans := []LinuxHostNativePlan{transit, ingress, exit}
	if err := closeHostDependencies(plans); err != nil {
		t.Fatal(err)
	}
	if got := plans[1].PrerequisiteScopes; !slices.Equal(got, []LinuxHostScope{exit.scope(), transit.scope()}) {
		t.Fatalf("ingress prerequisites are missing the exit fence: %+v", got)
	}
	steps, err := bindHostPlan(plans[1])
	if err != nil || !slices.Contains(steps[3].Prerequisites, hostStepID(exit.scope(), domain.ActivateIngress)) {
		t.Fatalf("native PlanHash input does not bind the exit: %+v %v", steps, err)
	}
	plans = []LinuxHostNativePlan{transit, ingress}
	if err := closeHostDependencies(plans); !errors.Is(err, ErrCompile) {
		t.Fatalf("missing exit returned %v", err)
	}
}
