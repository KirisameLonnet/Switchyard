package compiler

import (
	"encoding/hex"
	"fmt"
	"strings"

	"switchyard/internal/domain"
)

// Limits apply to both directions together. Tracing never searches for an
// alternative path: each step follows only an explicit selected next hop.
const (
	MaxPathTraceStates     = 4096
	MaxPathTraceSelections = 8192
)

// TraceForwardingStates traces two independently supplied, fixed-flow
// forwarding-state graphs. The caller must verify that the two snapshots form
// a consistent input, bind selections and contexts to those trusted snapshots,
// and ensure selected means a resolved choice, not merely a possible edge. IDs,
// source and digest are caller assertions; digest is not checked against bytes.
// The caller must supply an opaque packet context that changes across relevant
// translations. This function checks only the shape and continuity of input;
// no actual route, path, source identity, NAT, AllowedIPs, MTU, capability,
// authorization or installation is proved. A topology-arrived status means
// only the supplied goal waypoint was reached (even when start equals goal),
// not that a packet left an exit or returned to an ingress subject. It must
// never be used as permission to publish or as a path-acceptance result.
func TraceForwardingStates(input domain.PathTraceInput) (domain.PathTraceResult, error) {
	if strings.TrimSpace(input.TenantID) == "" {
		return domain.PathTraceResult{}, fmt.Errorf("tenant ID is required")
	}
	if input.Family != domain.PathIPv4 && input.Family != domain.PathIPv6 {
		return domain.PathTraceResult{}, fmt.Errorf("invalid address family %q", input.Family)
	}
	if exceedsTraceLimit(len(input.Forward.States), len(input.Return.States), MaxPathTraceStates) ||
		exceedsTraceLimit(len(input.Forward.Selections), len(input.Return.Selections), MaxPathTraceSelections) {
		return domain.PathTraceResult{}, fmt.Errorf("path trace input exceeds work limits")
	}
	forward, err := traceDirection(input.TenantID, input.Family, input.Forward)
	if err != nil {
		return domain.PathTraceResult{}, fmt.Errorf("forward: %w", err)
	}
	reverse, err := traceDirection(input.TenantID, input.Family, input.Return)
	if err != nil {
		return domain.PathTraceResult{}, fmt.Errorf("return: %w", err)
	}
	if stateNode(input.Forward, input.Forward.StartStateID) != stateNode(input.Return, input.Return.GoalStateID) ||
		stateNode(input.Forward, input.Forward.GoalStateID) != stateNode(input.Return, input.Return.StartStateID) {
		return domain.PathTraceResult{}, fmt.Errorf("forward and return endpoint nodes do not correspond")
	}
	return domain.PathTraceResult{TenantID: input.TenantID, Family: input.Family, Forward: forward, Return: reverse}, nil
}

// traceDirection has already validated that the requested state exists.
func stateNode(direction domain.DirectionalPathInput, id string) string {
	for _, state := range direction.States {
		if state.ID == id {
			return state.NodeID
		}
	}
	return ""
}

func exceedsTraceLimit(a, b, limit int) bool {
	return a > limit || b > limit-a
}

type pathStateContext struct {
	node, ingress, routing, packet string
}

func traceDirection(tenant string, family domain.PathAddressFamily, direction domain.DirectionalPathInput) (domain.DirectionalPathTrace, error) {
	if strings.TrimSpace(direction.StartStateID) == "" || strings.TrimSpace(direction.GoalStateID) == "" {
		return domain.DirectionalPathTrace{}, fmt.Errorf("start and goal state IDs are required")
	}
	if strings.TrimSpace(direction.Snapshot.SourceID) == "" || strings.TrimSpace(direction.Snapshot.Version) == "" || !validPathDigest(direction.Snapshot.Digest) {
		return domain.DirectionalPathTrace{}, fmt.Errorf("snapshot source, version and lowercase SHA-256 digest are required")
	}
	states := make(map[string]domain.ForwardingState, len(direction.States))
	contexts := make(map[pathStateContext]bool, len(direction.States))
	for _, state := range direction.States {
		if strings.TrimSpace(state.ID) == "" || state.TenantID != tenant || state.Family != family || strings.TrimSpace(state.NodeID) == "" || strings.TrimSpace(state.IngressInterfaceID) == "" || strings.TrimSpace(state.RoutingContextID) == "" || strings.TrimSpace(state.PacketContextID) == "" {
			return domain.DirectionalPathTrace{}, fmt.Errorf("invalid or out-of-scope forwarding state")
		}
		if _, duplicate := states[state.ID]; duplicate {
			return domain.DirectionalPathTrace{}, fmt.Errorf("duplicate forwarding state ID")
		}
		context := pathStateContext{state.NodeID, state.IngressInterfaceID, state.RoutingContextID, state.PacketContextID}
		if contexts[context] {
			return domain.DirectionalPathTrace{}, fmt.Errorf("duplicate forwarding state context")
		}
		contexts[context] = true
		states[state.ID] = state
	}
	if _, found := states[direction.StartStateID]; !found {
		return domain.DirectionalPathTrace{}, fmt.Errorf("start state is missing")
	}
	if _, found := states[direction.GoalStateID]; !found {
		return domain.DirectionalPathTrace{}, fmt.Errorf("goal state is missing")
	}
	selections := make(map[string][]domain.ForwardingSelection, len(direction.Selections))
	for _, selection := range direction.Selections {
		if _, found := states[selection.StateID]; !found {
			return domain.DirectionalPathTrace{}, fmt.Errorf("selection refers to a missing source state")
		}
		switch selection.Kind {
		case domain.ForwardSelected:
			if strings.TrimSpace(selection.NextStateID) == "" || strings.TrimSpace(selection.RouteID) == "" || strings.TrimSpace(selection.NextHopID) == "" || strings.TrimSpace(selection.OutgoingInterfaceID) == "" || strings.TrimSpace(selection.LinkID) == "" {
				return domain.DirectionalPathTrace{}, fmt.Errorf("selected next hop requires route, interface, link and next-hop IDs")
			}
		case domain.ForwardNoRoute, domain.ForwardUnknown, domain.ForwardAmbiguous:
			if selection.NextStateID != "" || selection.RouteID != "" || selection.NextHopID != "" || selection.OutgoingInterfaceID != "" || selection.LinkID != "" {
				return domain.DirectionalPathTrace{}, fmt.Errorf("unresolved selection cannot contain a selected edge")
			}
		default:
			return domain.DirectionalPathTrace{}, fmt.Errorf("unknown forwarding selection kind")
		}
		selections[selection.StateID] = append(selections[selection.StateID], selection)
	}

	result := domain.DirectionalPathTrace{Snapshot: direction.Snapshot}
	visited := make(map[string]bool, len(states))
	current := direction.StartStateID
	for {
		result.AtStateID = current
		if _, exists := states[current]; !exists {
			result.Status = domain.PathTraceUnknown
			return result, nil
		}
		result.StateIDs = append(result.StateIDs, current)
		if visited[current] {
			result.Status = domain.PathTraceLoop
			return result, nil
		}
		visited[current] = true
		if current == direction.GoalStateID {
			result.Status = domain.PathTraceArrived
			return result, nil
		}
		choices := selections[current]
		if len(choices) > 1 {
			result.Status = domain.PathTraceAmbiguous
			return result, nil
		}
		if len(choices) == 0 {
			result.Status = domain.PathTraceUnknown
			if direction.Complete {
				result.Status = domain.PathTraceNoPath
			}
			return result, nil
		}
		choice := choices[0]
		switch choice.Kind {
		case domain.ForwardUnknown:
			result.Status = domain.PathTraceUnknown
			return result, nil
		case domain.ForwardAmbiguous:
			result.Status = domain.PathTraceAmbiguous
			return result, nil
		case domain.ForwardNoRoute:
			result.Status = domain.PathTraceUnknown
			if direction.Complete {
				result.Status = domain.PathTraceNoPath
			}
			return result, nil
		case domain.ForwardSelected:
			result.Selections = append(result.Selections, choice)
			current = choice.NextStateID
		}
	}
}

func validPathDigest(digest string) bool {
	if len(digest) != 64 || digest != strings.ToLower(digest) {
		return false
	}
	_, err := hex.DecodeString(digest)
	return err == nil
}
