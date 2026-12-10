//go:build linux

package linuxnft

import (
	"context"
	"errors"

	"encoding/json"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

// ClearSelector removes a group's only element. The classifier's rule then
// finds no verdict and drops the group's new connections, which is the
// managed block: traffic never falls back to the main table's default route.
// It is not a switch to a candidate, so it cannot be expressed with a position.
func ClearSelector(ctx context.Context, nftPath, tenant string, lease RoutedLease, program domain.LinuxRoutedProgram,
	groupID string,
) error {
	if ctx == nil {
		return ErrSelector
	}
	group, ok := compiler.LinuxSelectorGroupOf(program, groupID)
	if !ok {
		return ErrSelector
	}
	// Emptying an already empty map is the same managed block, so a retried or
	// re-applied block succeeds instead of failing on a missing element.
	if ObserveSelectorEmpty(ctx, nftPath, program, groupID) == nil {
		return nil
	}
	if _, err := routedLeaseAttachments(nftPath, tenant, lease, program); err != nil {
		return ErrSelector
	}
	batch, err := selectorClear(program, group)
	if err != nil {
		return err
	}
	return runSelectorBatch(ctx, nftPath, lease, batch, func() error {
		return ObserveSelectorEmpty(ctx, nftPath, program, groupID)
	})
}

func selectorClear(program domain.LinuxRoutedProgram, group domain.LinuxSelectorGroup) ([]byte, error) {
	if program.Prerouting.Table == "" {
		return nil, ErrSelector
	}
	entries := []map[string]any{{"delete": map[string]any{"element": map[string]any{
		"family": "inet", "table": program.Prerouting.Table, "name": compiler.LinuxSelectorMapName(group.ID),
		"elem": []any{compiler.LinuxSelectorKey}}}}}
	return json.Marshal(selectorDefinition{Nftables: entries})
}

// ObserveSelectorEmpty proves the group's verdict map has no element and every
// preinstalled candidate chain still exists, so the block is the only reason
// the group is not forwarding.
func ObserveSelectorEmpty(ctx context.Context, nftPath string, program domain.LinuxRoutedProgram, groupID string) error {
	if ctx == nil {
		return ErrSelector
	}
	group, ok := compiler.LinuxSelectorGroupOf(program, groupID)
	if !ok {
		return ErrSelector
	}
	raw, err := runNFT(ctx, nftPath, nil, "-j", "--", "list", "map", "inet", program.Prerouting.Table,
		compiler.LinuxSelectorMapName(group.ID))
	if err != nil {
		return err
	}
	var live struct {
		Nftables []struct {
			Map *struct {
				Elem []any `json:"elem"`
			} `json:"map"`
		} `json:"nftables"`
	}
	if json.Unmarshal(raw, &live) != nil {
		return ErrSelector
	}
	found := false
	for _, entry := range live.Nftables {
		if entry.Map == nil {
			continue
		}
		found = true
		if len(entry.Map.Elem) != 0 {
			return ErrDrift
		}
	}
	if !found {
		return ErrSelector
	}
	for _, candidate := range group.Candidates {
		if _, err := runNFT(ctx, nftPath, nil, "-j", "--", "list", "chain", "inet", program.Prerouting.Table,
			compiler.LinuxSelectorChainName(group.ID, candidate.Position)); err != nil {
			return errors.Join(ErrDrift, err)
		}
	}
	return nil
}

// ReadSelector reports the group's currently installed position. present is
// false when the group is blocked (no element) or the map is absent.
func ReadSelector(ctx context.Context, nftPath string, program domain.LinuxRoutedProgram, groupID string) (domain.SelectorPosition, bool, error) {
	if ctx == nil {
		return 0, false, ErrSelector
	}
	group, ok := compiler.LinuxSelectorGroupOf(program, groupID)
	if !ok {
		return 0, false, ErrSelector
	}
	raw, err := runNFT(ctx, nftPath, nil, "-j", "--", "list", "map", "inet", program.Prerouting.Table,
		compiler.LinuxSelectorMapName(group.ID))
	if err != nil {
		return 0, false, err
	}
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
			return 0, false, ErrDrift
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

// SetSelectorFromEmpty restores a group the node had emptied. The normal switch
// deletes and re-adds the element so the replacement is one atomic instruction;
// with no element present that delete would fail, so the restore is an add-only
// transaction. The selector still only accepts an approved position.
func SetSelectorFromEmpty(ctx context.Context, nftPath, tenant string, lease RoutedLease, program domain.LinuxRoutedProgram,
	groupID string, position domain.SelectorPosition,
) error {
	if ctx == nil {
		return ErrSelector
	}
	group, ok := compiler.LinuxSelectorGroupOf(program, groupID)
	if !ok {
		return ErrSelector
	}
	candidate, ok := group.CandidateOf(position)
	if !ok {
		return ErrSelector
	}
	// Restoring the position already installed is a no-op, so a re-applied
	// restore after a restart succeeds instead of failing on a duplicate add.
	if current, present, err := ReadSelector(ctx, nftPath, program, groupID); err == nil && present && current == position {
		return nil
	}
	if _, err := routedLeaseAttachments(nftPath, tenant, lease, program); err != nil {
		return ErrSelector
	}
	entries, ok := compiler.LinuxSelectorElement(group, candidate.Position, program.Prerouting.Table)
	if !ok || len(entries) != 2 {
		return ErrSelector
	}
	// The first entry is the delete; an empty map has nothing to delete.
	batch, err := json.Marshal(selectorDefinition{Nftables: []map[string]any{selectorAddEntry(entries[1])}})
	if err != nil {
		return ErrSelector
	}
	return runSelectorBatch(ctx, nftPath, lease, batch, func() error {
		return ObserveSelector(ctx, nftPath, program, groupID, candidate.Position)
	})
}

func selectorAddEntry(entry any) map[string]any {
	raw, _ := json.Marshal(entry)
	var converted map[string]any
	_ = json.Unmarshal(raw, &converted)
	return converted
}
