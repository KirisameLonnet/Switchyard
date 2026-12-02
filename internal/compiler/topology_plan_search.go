package compiler

import "switchyard/internal/domain"

func (g topologyGraph) retain(previous []domain.ForwardingSelection) []*topologyHop {
	if len(previous) == 0 || len(previous) >= len(g.states) {
		return nil
	}
	path := make([]*topologyHop, 0, len(previous))
	current := g.start
	visited := map[string]bool{g.states[current].Ingress.Scope.NodeID: true}
	for _, selection := range previous {
		if selection.StateID != current || g.goals[current] {
			return nil
		}
		var match *topologyHop
		for _, hop := range g.adjacency[current] {
			if hop.problem == "" && hop.hop.Selection == selection {
				match = hop
				break
			}
		}
		if match == nil {
			return nil
		}
		current = selection.NextStateID
		node := g.states[current].Ingress.Scope.NodeID
		if visited[node] {
			return nil
		}
		visited[node] = true
		path = append(path, match)
	}
	if !g.goals[current] {
		return nil
	}
	return path
}

type topologySearchEntry struct {
	state  string
	node   string
	parent int
	hop    *topologyHop
}

func (g topologyGraph) shortest() ([]*topologyHop, error) {
	queue := []topologySearchEntry{{state: g.start, node: g.states[g.start].Ingress.Scope.NodeID, parent: -1}}
	problem := &TopologyPathError{Direction: g.direction, StateID: g.start, Reason: "no verified path to the selected endpoint"}
	work := 0
	for i := 0; i < len(queue); i++ {
		entry := queue[i]
		for _, hop := range g.adjacency[entry.state] {
			work++
			if work > maxTopologySearchWork {
				return nil, ErrTopologySearchLimit
			}
			selection := hop.hop.Selection
			if hop.problem != "" {
				if problem.LinkID == "" {
					problem.StateID, problem.LinkID, problem.Reason = entry.state, selection.LinkID, hop.problem
				}
				continue
			}
			nextNode := g.states[selection.NextStateID].Ingress.Scope.NodeID
			// Different ingress states may belong to one router. Revisiting
			// that router would create a physical forwarding loop.
			valid := true
			for cursor := i; cursor >= 0; cursor = queue[cursor].parent {
				work++
				if work > maxTopologySearchWork {
					return nil, ErrTopologySearchLimit
				}
				if queue[cursor].node == nextNode {
					valid = false
					if problem.LinkID == "" {
						problem.StateID, problem.LinkID, problem.Reason = entry.state, selection.LinkID, "path would revisit a router"
					}
					break
				}
			}
			if valid {
				queue = append(queue, topologySearchEntry{state: selection.NextStateID, node: nextNode, parent: i, hop: hop})
				if g.goals[selection.NextStateID] {
					return topologySearchPath(queue, len(queue)-1), nil
				}
			}
		}
	}
	return nil, problem
}

func topologySearchPath(queue []topologySearchEntry, index int) []*topologyHop {
	var reverse []*topologyHop
	for ; queue[index].parent >= 0; index = queue[index].parent {
		reverse = append(reverse, queue[index].hop)
	}
	for i, j := 0, len(reverse)-1; i < j; i, j = i+1, j-1 {
		reverse[i], reverse[j] = reverse[j], reverse[i]
	}
	return reverse
}
