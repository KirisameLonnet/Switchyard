//go:build linux

package openwrt

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

var (
	ErrPolicySelector      = errors.New("invalid OpenWrt policy selector")
	ErrPolicySelectorDrift = errors.New("OpenWrt policy selector drift detected")
)

const defaultNFTPath = "/usr/sbin/nft"

type selectorBatch struct {
	Nftables []map[string]any `json:"nftables"`
}

// SetPolicySelector atomically switches an approved OpenWrt fw4 selector group
// to position, verifying fw4 chain ownership beforehand and reading back the
// installed verdict element afterwards.
func SetPolicySelector(ctx context.Context, nftPath string, p domain.OpenWrtPolicyPreparation,
	groupID string, position domain.SelectorPosition,
) error {
	if ctx == nil || !compiler.ValidOpenWrtPolicyPreparation(p) {
		return ErrPolicySelector
	}
	program := p.Candidate.Program.Routing
	group, ok := compiler.LinuxSelectorGroupOf(program, groupID)
	if !ok {
		return ErrPolicySelector
	}
	if _, err := ObservePolicyTransition(ctx, p); err != nil {
		return err
	}
	entries, ok := compiler.LinuxSelectorElement(group, position, program.Prerouting.Table)
	if !ok {
		return ErrPolicySelector
	}
	batch, err := encodeSelectorBatch(entries)
	if err != nil {
		return err
	}
	if err := applyPolicySelectorBatch(ctx, nftPath, batch); err != nil {
		return err
	}
	return verifyPolicySelector(ctx, nftPath, program, group, position)
}

// RestorePolicySelector installs an approved position into an emptied OpenWrt
// selector verdict map. Restoring the already-installed position is a no-op.
func RestorePolicySelector(ctx context.Context, nftPath string, p domain.OpenWrtPolicyPreparation,
	groupID string, position domain.SelectorPosition,
) error {
	if ctx == nil || !compiler.ValidOpenWrtPolicyPreparation(p) {
		return ErrPolicySelector
	}
	program := p.Candidate.Program.Routing
	group, ok := compiler.LinuxSelectorGroupOf(program, groupID)
	if !ok {
		return ErrPolicySelector
	}
	candidate, ok := group.CandidateOf(position)
	if !ok {
		return ErrPolicySelector
	}
	if current, present, err := ReadPolicySelector(ctx, nftPath, program, groupID); err == nil && present && current == position {
		return nil
	}
	if _, err := ObservePolicyTransition(ctx, p); err != nil {
		return err
	}
	entries, ok := compiler.LinuxSelectorElement(group, candidate.Position, program.Prerouting.Table)
	if !ok || len(entries) != 2 {
		return ErrPolicySelector
	}
	batch, err := encodeSelectorBatch([]any{entries[1]})
	if err != nil {
		return err
	}
	if err := applyPolicySelectorBatch(ctx, nftPath, batch); err != nil {
		return err
	}
	return verifyPolicySelector(ctx, nftPath, program, group, candidate.Position)
}

// BlockPolicySelector removes the selector group's verdict element so new
// connections drop instead of falling back to the main routing table.
func BlockPolicySelector(ctx context.Context, nftPath string, p domain.OpenWrtPolicyPreparation,
	groupID string,
) error {
	if ctx == nil || !compiler.ValidOpenWrtPolicyPreparation(p) {
		return ErrPolicySelector
	}
	program := p.Candidate.Program.Routing
	group, ok := compiler.LinuxSelectorGroupOf(program, groupID)
	if !ok {
		return ErrPolicySelector
	}
	if err := verifyPolicySelectorEmpty(ctx, nftPath, program, group); err == nil {
		return nil
	}
	if _, err := ObservePolicyTransition(ctx, p); err != nil {
		return err
	}
	batch, err := json.Marshal(selectorBatch{Nftables: []map[string]any{{
		"delete": map[string]any{"element": map[string]any{
			"family": "inet",
			"table":  program.Prerouting.Table,
			"name":   compiler.LinuxSelectorMapName(group.ID),
			"elem":   []any{compiler.LinuxSelectorKey},
		}},
	}}})
	if err != nil {
		return ErrPolicySelector
	}
	if err := applyPolicySelectorBatch(ctx, nftPath, batch); err != nil {
		return err
	}
	return verifyPolicySelectorEmpty(ctx, nftPath, program, group)
}

// ReadPolicySelector reads the currently installed selector position from fw4.
// An empty map returns (0, false, nil); an unexpected target returns drift.
func ReadPolicySelector(ctx context.Context, nftPath string, program domain.LinuxRoutedProgram,
	groupID string,
) (domain.SelectorPosition, bool, error) {
	if ctx == nil || program.Prerouting.Table == "" {
		return 0, false, ErrPolicySelector
	}
	group, ok := compiler.LinuxSelectorGroupOf(program, groupID)
	if !ok {
		return 0, false, ErrPolicySelector
	}
	raw, err := queryPolicySelectorNFT(ctx, nftPath, "-j", "--", "list", "map", "inet",
		program.Prerouting.Table, compiler.LinuxSelectorMapName(group.ID))
	if err != nil {
		return 0, false, err
	}
	return parsePolicySelectorPosition(group, raw)
}

func verifyPolicySelector(ctx context.Context, nftPath string, program domain.LinuxRoutedProgram,
	group domain.LinuxSelectorGroup, position domain.SelectorPosition,
) error {
	candidate, ok := group.CandidateOf(position)
	if !ok {
		return ErrPolicySelector
	}
	raw, err := queryPolicySelectorNFT(ctx, nftPath, "-j", "--", "list", "map", "inet",
		program.Prerouting.Table, compiler.LinuxSelectorMapName(group.ID))
	if err != nil {
		return err
	}
	target, found, err := parsePolicySelectorTarget(raw)
	if err != nil || !found || target != compiler.LinuxSelectorChainName(group.ID, candidate.Position) {
		return ErrPolicySelectorDrift
	}
	return verifySelectorCandidateChains(ctx, nftPath, program.Prerouting.Table, group)
}

func verifyPolicySelectorEmpty(ctx context.Context, nftPath string, program domain.LinuxRoutedProgram,
	group domain.LinuxSelectorGroup,
) error {
	raw, err := queryPolicySelectorNFT(ctx, nftPath, "-j", "--", "list", "map", "inet",
		program.Prerouting.Table, compiler.LinuxSelectorMapName(group.ID))
	if err != nil {
		return err
	}
	_, found, err := parsePolicySelectorTarget(raw)
	if err != nil || found {
		return ErrPolicySelectorDrift
	}
	return verifySelectorCandidateChains(ctx, nftPath, program.Prerouting.Table, group)
}

func verifySelectorCandidateChains(ctx context.Context, nftPath, table string, group domain.LinuxSelectorGroup) error {
	for _, current := range group.Candidates {
		if _, err := queryPolicySelectorNFT(ctx, nftPath, "-j", "--", "list", "chain", "inet", table,
			compiler.LinuxSelectorChainName(group.ID, current.Position)); err != nil {
			return ErrPolicySelectorDrift
		}
	}
	return nil
}

func encodeSelectorBatch(entries []any) ([]byte, error) {
	raw, err := json.Marshal(entries)
	if err != nil {
		return nil, ErrPolicySelector
	}
	var converted []map[string]any
	if json.Unmarshal(raw, &converted) != nil {
		return nil, ErrPolicySelector
	}
	return json.Marshal(selectorBatch{Nftables: converted})
}

func parsePolicySelectorPosition(group domain.LinuxSelectorGroup, raw []byte) (domain.SelectorPosition, bool, error) {
	target, found, err := parsePolicySelectorTarget(raw)
	if err != nil || !found {
		return 0, false, err
	}
	for _, candidate := range group.Candidates {
		if compiler.LinuxSelectorChainName(group.ID, candidate.Position) == target {
			return candidate.Position, true, nil
		}
	}
	return 0, false, ErrPolicySelectorDrift
}

func parsePolicySelectorTarget(raw []byte) (string, bool, error) {
	var live struct {
		Nftables []struct {
			Map *struct {
				Elem []any `json:"elem"`
			} `json:"map"`
		} `json:"nftables"`
	}
	if json.Unmarshal(raw, &live) != nil {
		return "", false, ErrPolicySelector
	}
	for _, entry := range live.Nftables {
		if entry.Map == nil {
			continue
		}
		if len(entry.Map.Elem) == 0 {
			return "", false, nil
		}
		if len(entry.Map.Elem) != 1 {
			return "", false, ErrPolicySelector
		}
		pair, _ := entry.Map.Elem[0].([]any)
		if len(pair) != 2 {
			return "", false, ErrPolicySelector
		}
		key, ok := pair[0].(float64)
		if !ok || key != compiler.LinuxSelectorKey {
			return "", false, ErrPolicySelector
		}
		verdict, _ := pair[1].(map[string]any)
		target, _ := verdict["goto"].(map[string]any)
		name, _ := target["target"].(string)
		if name == "" {
			return "", false, ErrPolicySelector
		}
		return name, true, nil
	}
	return "", false, ErrPolicySelectorDrift
}

func queryPolicySelectorNFT(ctx context.Context, nftPath string, args ...string) ([]byte, error) {
	if nftPath == "" {
		nftPath = defaultNFTPath
	}
	return nativeQuery(ctx, nftPath, args...)
}

func applyPolicySelectorBatch(ctx context.Context, nftPath string, batch []byte) error {
	if nftPath == "" {
		nftPath = defaultNFTPath
	}
	cmd := exec.CommandContext(ctx, nftPath, "-j", "-f", "-")
	cmd.Stdin = bytes.NewReader(batch)
	cmd.Env = []string{"LC_ALL=C", "PATH=/sbin:/bin:/usr/sbin:/usr/bin"}
	cmd.Dir = "/"
	cmd.Stdout, cmd.Stderr = &boundedObservation{}, &boundedObservation{}
	cmd.WaitDelay = time.Second
	return cmd.Run()
}
