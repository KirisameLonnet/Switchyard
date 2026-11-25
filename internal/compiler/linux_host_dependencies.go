package compiler

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"

	"switchyard/internal/domain"
)

const maxHostDependencies = 16

type RouteScope struct {
	NodeID      string `json:"nodeId"`
	NamespaceID string `json:"namespaceId"`
}

type LinuxHostScope = RouteScope

func (p LinuxHostNativePlan) scope() LinuxHostScope {
	return LinuxHostScope{NodeID: p.Program.NodeID, NamespaceID: p.Program.NamespaceID}
}

func hostStepID(scope LinuxHostScope, stage domain.NativeStage) string {
	digest := sha256.Sum256([]byte(LinuxHostPlanSchema + "\x00" + scope.NodeID + "\x00" + scope.NamespaceID + "\x00" + string(stage)))
	return hex.EncodeToString(digest[:])
}

func addRoutePrerequisites(step *domain.NativePlanStep, local RouteScope, prerequisites []RouteScope, activationID func(RouteScope) string) error {
	if len(prerequisites) > maxHostDependencies {
		return ErrInvalidPlan
	}
	for i, remote := range prerequisites {
		if !validPlanID(remote.NodeID) || !validPlanID(remote.NamespaceID) || remote == local ||
			i > 0 && compareHostScopes(prerequisites[i-1], remote) >= 0 {
			return ErrInvalidPlan
		}
		id := activationID(remote)
		if id == "" {
			return ErrInvalidPlan
		}
		step.Prerequisites = append(step.Prerequisites, id)
	}
	return nil
}

func compareHostScopes(a, b LinuxHostScope) int {
	if a.NodeID != b.NodeID {
		return strings.Compare(a.NodeID, b.NodeID)
	}
	return strings.Compare(a.NamespaceID, b.NamespaceID)
}

func sortedHostScopes(set map[LinuxHostScope]bool) []LinuxHostScope {
	var result []LinuxHostScope
	for scope := range set {
		result = append(result, scope)
	}
	slices.SortFunc(result, compareHostScopes)
	return result
}

func collectHostDependencies(local compileNodeScope, input domain.PathTraceInput, trace domain.PathTraceResult,
	nodes map[string][]LinuxHostScope, remote map[LinuxHostScope]bool,
) error {
	direction := func(observed domain.DirectionalPathInput, selected domain.DirectionalPathTrace) error {
		visited := make(map[string]bool, len(selected.StateIDs))
		for _, id := range selected.StateIDs {
			visited[id] = true
		}
		for _, state := range observed.States {
			if state.NodeID == local.node || !visited[state.ID] {
				continue
			}
			scopes := nodes[state.NodeID]
			if len(scopes) > 1 {
				return CompileDiagnostic{Code: "ambiguous-identity", NodeID: state.NodeID,
					Field: "inventory.witnesses", Details: "the path crosses a managed node with an ambiguous namespace"}
			}
			if len(scopes) == 1 {
				remote[scopes[0]] = true
			}
		}
		return nil
	}
	if err := direction(input.Forward, trace.Forward); err != nil {
		return err
	}
	return direction(input.Return, trace.Return)
}

// closeHostDependencies expands each scope's prerequisites transitively. A
// node can then compare every required remote fence without reading another
// node's artifact. Cycles and prerequisites with no native plan fail closed.
func closeHostDependencies(plans []LinuxHostNativePlan) error {
	direct := make(map[LinuxHostScope][]LinuxHostScope, len(plans))
	for _, plan := range plans {
		scope := plan.scope()
		if _, exists := direct[scope]; exists {
			return ErrInvalidPlan
		}
		direct[scope] = plan.PrerequisiteScopes
	}
	closed, err := closeRouteDependencies(direct)
	if err != nil {
		return err
	}
	for i := range plans {
		plans[i].PrerequisiteScopes = closed[plans[i].scope()]
	}
	return nil
}

func closeRouteDependencies(direct map[LinuxHostScope][]LinuxHostScope) (map[LinuxHostScope][]LinuxHostScope, error) {
	closed := make(map[LinuxHostScope][]LinuxHostScope, len(direct))
	visiting := make(map[LinuxHostScope]bool, len(direct))
	var visit func(LinuxHostScope) error
	visit = func(scope LinuxHostScope) error {
		if visiting[scope] {
			return CompileDiagnostic{Code: "unreachable-path", NodeID: scope.NodeID,
				Field: "dependencies", Details: "cyclic managed node activation"}
		}
		if _, done := closed[scope]; done {
			return nil
		}
		prerequisites, exists := direct[scope]
		if !exists {
			return CompileDiagnostic{Code: "unsupported-capability", NodeID: scope.NodeID,
				Field: "dependencies", Details: "managed prerequisite has no native plan"}
		}
		visiting[scope] = true
		result := make(map[LinuxHostScope]bool)
		for _, remote := range prerequisites {
			if err := visit(remote); err != nil {
				return err
			}
			result[remote] = true
			for _, transitive := range closed[remote] {
				result[transitive] = true
			}
			if len(result) > maxHostDependencies {
				return CompileDiagnostic{Code: "unsupported-capability", NodeID: scope.NodeID,
					Field: "dependencies", Details: "managed prerequisite count exceeds the supported bound"}
			}
		}
		closed[scope] = sortedHostScopes(result)
		delete(visiting, scope)
		return nil
	}
	scopes := make([]LinuxHostScope, 0, len(direct))
	for scope := range direct {
		scopes = append(scopes, scope)
	}
	slices.SortFunc(scopes, compareHostScopes)
	for _, scope := range scopes {
		if err := visit(scope); err != nil {
			return nil, err
		}
	}
	return closed, nil
}
