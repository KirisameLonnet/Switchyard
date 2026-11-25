package compiler

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"

	"switchyard/internal/domain"
)

const maxHostDependencies = 16

type LinuxHostScope struct {
	NodeID      string `json:"nodeId"`
	NamespaceID string `json:"namespaceId"`
}

func (p LinuxHostNativePlan) scope() LinuxHostScope {
	return LinuxHostScope{NodeID: p.Program.NodeID, NamespaceID: p.Program.NamespaceID}
}

func hostStepID(scope LinuxHostScope, stage domain.NativeStage) string {
	digest := sha256.Sum256([]byte(LinuxHostPlanSchema + "\x00" + scope.NodeID + "\x00" + scope.NamespaceID + "\x00" + string(stage)))
	return hex.EncodeToString(digest[:])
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
	indices := make(map[LinuxHostScope]int, len(plans))
	for i, plan := range plans {
		scope := plan.scope()
		if _, exists := indices[scope]; exists {
			return ErrInvalidPlan
		}
		indices[scope] = i
	}
	states := make([]uint8, len(plans))
	var visit func(int) error
	visit = func(i int) error {
		const visiting, closed = 1, 2
		switch states[i] {
		case visiting:
			return CompileDiagnostic{Code: "unreachable-path", NodeID: plans[i].Program.NodeID,
				Field: "dependencies", Details: "cyclic managed node activation"}
		case closed:
			return nil
		}
		states[i] = visiting
		result := make(map[LinuxHostScope]bool)
		for _, remote := range plans[i].PrerequisiteScopes {
			index, exists := indices[remote]
			if !exists {
				return CompileDiagnostic{Code: "unsupported-capability", NodeID: remote.NodeID,
					Field: "dependencies", Details: "managed prerequisite has no native plan"}
			}
			if err := visit(index); err != nil {
				return err
			}
			result[remote] = true
			for _, transitive := range plans[index].PrerequisiteScopes {
				result[transitive] = true
			}
			if len(result) > maxHostDependencies {
				return CompileDiagnostic{Code: "unsupported-capability", NodeID: plans[i].Program.NodeID,
					Field: "dependencies", Details: "managed prerequisite count exceeds the supported bound"}
			}
		}
		plans[i].PrerequisiteScopes = sortedHostScopes(result)
		states[i] = closed
		return nil
	}
	for i := range plans {
		if err := visit(i); err != nil {
			return err
		}
	}
	return nil
}
