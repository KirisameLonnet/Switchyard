//go:build linux

package linuxnft

import (
	"context"
	"encoding/json"
	"errors"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

var ErrSelector = errors.New("invalid Linux policy selector")

// selectorDefinition is the rendered nft JSON of one group's structure.
type selectorDefinition struct {
	Nftables []map[string]any `json:"nftables"`
}

// selectorStructure returns the idempotent structure batch of every published
// group. Adding an existing chain or map succeeds, flushing clears older rules,
// and the element always names the version's initial approved candidate.
func selectorStructure(program domain.LinuxRoutedProgram, table string, retained map[string]domain.SelectorPosition) ([]byte, error) {
	if table == "" || !compiler.LinuxSelectorValid(program) {
		return nil, ErrSelector
	}
	entries := make([]map[string]any, 0, len(program.Selectors)*8)
	for _, group := range program.Selectors {
		entries = append(entries, compiler.LinuxSelectorDefinitions(group, table)...)
		// The structure batch flushes the map. Repreparing the same version
		// keeps the position the dataplane already selected, so an approved
		// local switch survives reconciliation; any other version publishes
		// its own initial position.
		position := group.Initial
		if previous, ok := retained[group.ID]; ok {
			if _, approved := group.CandidateOf(previous); approved {
				position = previous
			}
		}
		raw, err := json.Marshal(compiler.LinuxSelectorInitialElement(group, table, position))
		var add []map[string]any
		if err != nil || json.Unmarshal(raw, &add) != nil {
			return nil, ErrSelector
		}
		entries = append(entries, add...)
	}
	return json.Marshal(selectorDefinition{Nftables: entries})
}

// selectorSwitch returns the one transaction that moves a group to an approved
// position. Deleting and re-adding the same constant key makes the change
// atomic; established connections keep their conntrack mark.
func selectorSwitch(program domain.LinuxRoutedProgram, table, groupID string, position domain.SelectorPosition) ([]byte, error) {
	group, ok := compiler.LinuxSelectorGroupOf(program, groupID)
	if !ok {
		return nil, ErrSelector
	}
	entries, ok := compiler.LinuxSelectorElement(group, position, table)
	if !ok {
		return nil, ErrSelector
	}
	converted := make([]map[string]any, 0, len(entries))
	raw, err := json.Marshal(entries)
	if err != nil || json.Unmarshal(raw, &converted) != nil {
		return nil, ErrSelector
	}
	return json.Marshal(selectorDefinition{Nftables: converted})
}

// PrepareRoutedSelector installs every published group before the classifier
// references it. The whole structure is one nftables transaction.
func PrepareRoutedSelector(ctx context.Context, nftPath, tenant string, lease RoutedLease, program domain.LinuxRoutedProgram) error {
	if ctx == nil || len(program.Selectors) == 0 {
		return ErrSelector
	}
	if _, err := routedLeaseAttachments(nftPath, tenant, lease, program); err != nil {
		return err
	}
	return prepareSelectorStructures(ctx, nftPath, lease, program)
}

// prepareSelectorStructures writes the idempotent structure batch. Re-running
// it converges on this version's initial approved candidate; a switch made
// later in the same version is re-established only by the switch itself.
func prepareSelectorStructures(ctx context.Context, nftPath string, lease RoutedLease, program domain.LinuxRoutedProgram) error {
	retained, err := observeSelectorPositions(ctx, nftPath, program)
	if err != nil {
		return err
	}
	batch, err := selectorStructure(program, program.Prerouting.Table, retained)
	if err != nil {
		return err
	}
	return runSelectorBatch(ctx, nftPath, lease, batch)
}

// observeSelectorPositions reads the element each published group currently
// has. A group whose map is absent or empty is a fresh install and keeps its
// initial position.
func observeSelectorPositions(ctx context.Context, nftPath string, program domain.LinuxRoutedProgram) (map[string]domain.SelectorPosition, error) {
	retained := make(map[string]domain.SelectorPosition, len(program.Selectors))
	for _, group := range program.Selectors {
		raw, err := runNFT(ctx, nftPath, nil, "-j", "--", "list", "map", "inet", program.Prerouting.Table,
			compiler.LinuxSelectorMapName(group.ID))
		if err != nil {
			continue
		}
		position, found, err := selectorElementPosition(group, raw)
		if err != nil {
			return nil, err
		}
		if found {
			retained[group.ID] = position
		}
	}
	return retained, nil
}

// selectorElementPosition maps the installed element target back to an approved
// position. An empty map means no candidate has been published yet.
func selectorElementPosition(group domain.LinuxSelectorGroup, raw []byte) (domain.SelectorPosition, bool, error) {
	var live struct {
		Nftables []struct {
			Map *struct {
				Elem []any `json:"elem"`
			} `json:"map"`
		} `json:"nftables"`
	}
	if json.Unmarshal(raw, &live) != nil {
		return 0, false, ErrSelector
	}
	for _, entry := range live.Nftables {
		if entry.Map == nil {
			continue
		}
		if len(entry.Map.Elem) == 0 {
			return 0, false, nil
		}
		if len(entry.Map.Elem) != 1 {
			return 0, false, ErrSelector
		}
		target, err := selectorElementTarget(raw)
		if err != nil {
			return 0, false, err
		}
		for _, candidate := range group.Candidates {
			if compiler.LinuxSelectorChainName(group.ID, candidate.Position) == target {
				return candidate.Position, true, nil
			}
		}
		return 0, false, ErrDrift
	}
	return 0, false, ErrSelector
}

// SetSelector moves one policy group to an approved candidate position. A
// position outside this version's candidates is rejected before any write.
func SetSelector(ctx context.Context, nftPath, tenant string, lease RoutedLease, program domain.LinuxRoutedProgram,
	groupID string, position domain.SelectorPosition,
) error {
	if ctx == nil {
		return ErrSelector
	}
	if _, ok := compiler.LinuxSelectorGroupOf(program, groupID); !ok {
		return ErrSelector
	}
	if _, err := routedLeaseAttachments(nftPath, tenant, lease, program); err != nil {
		return err
	}
	batch, err := selectorSwitch(program, program.Prerouting.Table, groupID, position)
	if err != nil {
		return err
	}
	return runSelectorBatch(ctx, nftPath, lease, batch, func() error {
		return ObserveSelector(ctx, nftPath, program, groupID, position)
	})
}

// runSelectorBatch applies one atomic nftables transaction. A switch passes a
// verify callback that reads the element back, so a silently ignored batch
// cannot be mistaken for a completed switch.
func runSelectorBatch(ctx context.Context, nftPath string, lease RoutedLease, batch []byte, verify ...func() error) error {
	if err := verifyNamespace(lease.Prerouting); err != nil {
		return err
	}
	if _, err := runNFT(ctx, nftPath, batch, "-j", "-f", "-"); err != nil {
		return err
	}
	if len(verify) != 0 && verify[0] != nil {
		return verify[0]()
	}
	return nil
}

// ObserveSelector proves the installed element names the expected candidate
// chain and every candidate chain of the group still exists.
func ObserveSelector(ctx context.Context, nftPath string, program domain.LinuxRoutedProgram, groupID string,
	position domain.SelectorPosition,
) error {
	group, ok := compiler.LinuxSelectorGroupOf(program, groupID)
	if !ok {
		return ErrSelector
	}
	candidate, ok := group.CandidateOf(position)
	if !ok {
		return ErrSelector
	}
	raw, err := runNFT(ctx, nftPath, nil, "-j", "--", "list", "map", "inet", program.Prerouting.Table, compiler.LinuxSelectorMapName(group.ID))
	if err != nil {
		return err
	}
	target, err := selectorElementTarget(raw)
	if err != nil || target != compiler.LinuxSelectorChainName(group.ID, candidate.Position) {
		return ErrDrift
	}
	for _, current := range group.Candidates {
		if _, err := runNFT(ctx, nftPath, nil, "-j", "--", "list", "chain", "inet", program.Prerouting.Table,
			compiler.LinuxSelectorChainName(group.ID, current.Position)); err != nil {
			return ErrDrift
		}
	}
	return nil
}

// selectorElementTarget reads the constant element's verdict target. The
// readback nests elements under the map object.
func selectorElementTarget(raw []byte) (string, error) {
	var live struct {
		Nftables []struct {
			Map *struct {
				Elem []any `json:"elem"`
			} `json:"map"`
		} `json:"nftables"`
	}
	if json.Unmarshal(raw, &live) != nil {
		return "", ErrSelector
	}
	for _, entry := range live.Nftables {
		if entry.Map == nil {
			continue
		}
		if len(entry.Map.Elem) != 1 {
			return "", ErrSelector
		}
		pair, _ := entry.Map.Elem[0].([]any)
		if len(pair) != 2 {
			return "", ErrSelector
		}
		key, ok := pair[0].(float64)
		if !ok || key != compiler.LinuxSelectorKey {
			return "", ErrSelector
		}
		verdict, _ := pair[1].(map[string]any)
		target, _ := verdict["goto"].(map[string]any)
		name, _ := target["target"].(string)
		if name == "" {
			return "", ErrSelector
		}
		return name, nil
	}
	return "", ErrDrift
}

// SelectorPositions returns the approved positions of one group.
func SelectorPositions(group domain.LinuxSelectorGroup) []domain.SelectorPosition {
	positions := make([]domain.SelectorPosition, 0, len(group.Candidates))
	for _, candidate := range group.Candidates {
		positions = append(positions, candidate.Position)
	}
	return positions
}
