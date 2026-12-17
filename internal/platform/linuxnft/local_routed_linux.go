//go:build linux

package linuxnft

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"runtime"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

var ErrLocalLease = errors.New("nftables OUTPUT chain lease could not be verified")
var ErrLocalPolicy = errors.New("local-originated policy could not be installed or observed")

// LocalLease is the node's own OUTPUT classification chain. It is separate
// from the forwarded classifier and guard, so the two directions cannot
// overwrite each other.
type LocalLease struct {
	BlockLease
}

type LocalPolicyObservation struct {
	Generation uint32 `json:"generation"`
	Digest     string `json:"digest"`
	Installed  bool   `json:"installed"`
}

// PrepareLocalPolicy proves the leased OUTPUT chain is attached and that the
// rendered batch and every selector group are valid, leaving native state
// untouched. It also returns the digest of the current chain so an install can
// be proven to have replaced the same predecessor.
func PrepareLocalPolicy(ctx context.Context, nftPath string, lease LocalLease, policy domain.LinuxLocalPolicy) (LocalPolicyObservation, error) {
	var empty LocalPolicyObservation
	if ctx == nil || !validLocalLease(nftPath, lease) || !localPolicyStructureValid(policy) {
		return empty, ErrLocalLease
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := verifyNamespace(lease.BlockLease); err != nil {
		return empty, err
	}
	batch, err := compiler.RenderLinuxLocalRouteNFT(policy, localChain(lease))
	if err != nil {
		return empty, ErrLocalPolicy
	}
	structure, err := localSelectorStructure(policy, lease.Table)
	if err != nil {
		return empty, ErrLocalPolicy
	}
	// The classifier references group chains, so the structure and the rules
	// must be checked as one batch: a check of the rules alone has no target.
	combined, err := combineLocalBatches(structure, batch)
	if err != nil {
		return empty, ErrLocalPolicy
	}
	if _, err := runNFT(ctx, nftPath, combined, "-j", "--check", "-f", "-"); err != nil {
		return empty, errors.Join(ErrLocalPolicy, errors.New("local batch check"), err)
	}
	conn, err := openNFT(ctx)
	if err != nil {
		return empty, err
	}
	defer conn.Close()
	generation, err := readGeneration(conn)
	if err != nil {
		return empty, err
	}
	ruleset, err := runNFT(ctx, nftPath, nil, "-j", "--", "list", "ruleset")
	if err != nil {
		return empty, err
	}
	version, err := rulesetVersion(ruleset)
	if err != nil {
		return empty, errors.Join(ErrLocalLease, err)
	}
	if err := checkChainAttachment(ruleset, lease.BlockLease, version, "output"); err != nil {
		return empty, errors.Join(ErrLocalLease, err)
	}
	raw, err := runNFT(ctx, nftPath, nil, "-j", "--", "list", "chain", "inet", lease.Table, lease.Chain)
	if err != nil {
		return empty, err
	}
	after, err := readGeneration(conn)
	if err != nil || after != generation {
		return empty, ErrDrift
	}
	digest := sha256.Sum256(raw)
	return LocalPolicyObservation{Generation: generation, Digest: hex.EncodeToString(digest[:])}, nil
}

// ActivateLocalPolicy installs every selector group and then the OUTPUT
// classification in one nftables transaction, and returns the stable readback.
func ActivateLocalPolicy(ctx context.Context, nftPath string, lease LocalLease, policy domain.LinuxLocalPolicy,
) (LocalPolicyObservation, error) {
	var empty LocalPolicyObservation
	if _, err := PrepareLocalPolicy(ctx, nftPath, lease, policy); err != nil {
		if !errors.Is(err, ErrLeaseHookType) {
			return empty, err
		}
		// A filter-typed OUTPUT hook is replaced by a route-typed one in one
		// nftables transaction, so no packet ever sees a missing hook. Any
		// other shape was already rejected by the lease check above.
		if upgradeErr := upgradeLocalHookChain(ctx, nftPath, lease); upgradeErr != nil {
			return empty, errors.Join(ErrLocalLease, ErrLeaseHookType, upgradeErr)
		}
		if _, err := PrepareLocalPolicy(ctx, nftPath, lease, policy); err != nil {
			return empty, err
		}
	}
	structure, err := localSelectorStructure(policy, lease.Table)
	if err != nil {
		return empty, ErrLocalPolicy
	}
	batch, err := compiler.RenderLinuxLocalRouteNFT(policy, localChain(lease))
	if err != nil {
		return empty, ErrLocalPolicy
	}
	if err := runLocalBatch(ctx, nftPath, lease.BlockLease, structure); err != nil {
		return empty, err
	}
	if err := runLocalBatch(ctx, nftPath, lease.BlockLease, batch); err != nil {
		return empty, err
	}
	return ObserveLocalPolicy(ctx, nftPath, lease)
}

// ObserveLocalPolicy reads the OUTPUT chain twice and reports the stable digest
// with whether it holds at least one classification rule.
func ObserveLocalPolicy(ctx context.Context, nftPath string, lease LocalLease) (LocalPolicyObservation, error) {
	var empty LocalPolicyObservation
	if ctx == nil || !validLocalLease(nftPath, lease) {
		return empty, ErrLocalLease
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := verifyNamespace(lease.BlockLease); err != nil {
		return empty, err
	}
	conn, err := openNFT(ctx)
	if err != nil {
		return empty, err
	}
	defer conn.Close()
	generation, err := readGeneration(conn)
	if err != nil {
		return empty, err
	}
	first, installed, err := localChainReadback(ctx, nftPath, lease)
	if err != nil {
		return empty, err
	}
	second, again, err := localChainReadback(ctx, nftPath, lease)
	if err != nil || first != second || installed != again {
		return empty, ErrDrift
	}
	after, err := readGeneration(conn)
	if err != nil || after != generation {
		return empty, ErrDrift
	}
	return LocalPolicyObservation{Generation: generation, Digest: first, Installed: installed}, nil
}

// ClearLocalPolicy flushes only the leased OUTPUT chain and the selector groups
// this node published, leaving forwarded classification untouched.
func ClearLocalPolicy(ctx context.Context, nftPath string, lease LocalLease, policy domain.LinuxLocalPolicy) error {
	if ctx == nil || !validLocalLease(nftPath, lease) {
		return ErrLocalLease
	}
	if err := runLocalBatch(ctx, nftPath, lease.BlockLease, []byte(`{"nftables":[{"flush":{"chain":{"family":"inet","table":"`+
		lease.Table+`","name":"`+lease.Chain+`"}}}]}`)); err != nil {
		return err
	}
	for _, group := range policy.Selectors {
		clear := `{"nftables":[{"delete":{"map":{"family":"inet","table":"` + lease.Table + `","name":"` +
			compiler.LinuxSelectorMapName(group.ID) + `"}}}]}`
		_ = runLocalBatch(ctx, nftPath, lease.BlockLease, []byte(clear))
	}
	return nil
}

func combineLocalBatches(batches ...[]byte) ([]byte, error) {
	entries := make([]map[string]any, 0, 64)
	for _, raw := range batches {
		var parsed struct {
			Nftables []map[string]any `json:"nftables"`
		}
		if len(raw) == 0 || json.Unmarshal(raw, &parsed) != nil {
			return nil, ErrLocalPolicy
		}
		entries = append(entries, parsed.Nftables...)
	}
	return json.Marshal(map[string]any{"nftables": entries})
}

func localChainReadback(ctx context.Context, nftPath string, lease LocalLease) (string, bool, error) {
	raw, err := runNFT(ctx, nftPath, nil, "-j", "--", "list", "chain", "inet", lease.Table, lease.Chain)
	if err != nil {
		return "", false, err
	}
	rules, err := readRoutedRules(raw)
	if err != nil {
		return "", false, err
	}
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:]), len(rules) != 0, nil
}

func runLocalBatch(ctx context.Context, nftPath string, lease BlockLease, batch []byte) error {
	if err := verifyNamespace(lease); err != nil {
		return err
	}
	if _, err := runNFT(ctx, nftPath, batch, "-j", "-f", "-"); err != nil {
		return errors.Join(ErrLocalPolicy, err)
	}
	return nil
}

// SetLocalSelector moves one published group to an approved candidate. The
// forwarded and local directions share the group, so one switch moves both.
func SetLocalSelector(ctx context.Context, nftPath string, lease LocalLease, policy domain.LinuxLocalPolicy,
	groupID string, position domain.SelectorPosition,
) error {
	if ctx == nil || !validLocalLease(nftPath, lease) || !localPolicyStructureValid(policy) {
		return ErrLocalLease
	}
	group, ok := compiler.LinuxSelectorGroupOf(domain.LinuxRoutedProgram{Selectors: policy.Selectors}, groupID)
	if !ok {
		return ErrLocalPolicy
	}
	entries, ok := compiler.LinuxSelectorElement(group, position, lease.Table)
	if !ok {
		return ErrLocalPolicy
	}
	// nft -f expects one ruleset object, not a bare array of operations.
	raw, err := json.Marshal(map[string]any{"nftables": entries})
	if err != nil {
		return ErrLocalPolicy
	}
	if err := runLocalBatch(ctx, nftPath, lease.BlockLease, raw); err != nil {
		return err
	}
	return ObserveLocalSelector(ctx, nftPath, lease.Table, policy, groupID, position)
}

// ObserveLocalSelector proves the installed element names the expected chain.
func ObserveLocalSelector(ctx context.Context, nftPath, table string, policy domain.LinuxLocalPolicy, groupID string,
	position domain.SelectorPosition,
) error {
	group, ok := compiler.LinuxSelectorGroupOf(domain.LinuxRoutedProgram{Selectors: policy.Selectors}, groupID)
	if !ok {
		return ErrLocalPolicy
	}
	candidate, ok := group.CandidateOf(position)
	if !ok {
		return ErrLocalPolicy
	}
	raw, err := runNFT(ctx, nftPath, nil, "-j", "--", "list", "map", "inet", table, compiler.LinuxSelectorMapName(group.ID))
	if err != nil {
		return err
	}
	target, err := selectorElementTarget(raw)
	if err != nil || target != compiler.LinuxSelectorChainName(group.ID, candidate.Position) {
		return ErrDrift
	}
	return nil
}

// LocalSelectorPositions returns the approved positions of one published group.
func LocalSelectorPositions(policy domain.LinuxLocalPolicy, groupID string) ([]domain.SelectorPosition, bool) {
	group, ok := compiler.LinuxSelectorGroupOf(domain.LinuxRoutedProgram{Selectors: policy.Selectors}, groupID)
	if !ok {
		return nil, false
	}
	positions := make([]domain.SelectorPosition, 0, len(group.Candidates))
	for _, candidate := range group.Candidates {
		positions = append(positions, candidate.Position)
	}
	return positions, true
}

// localChain binds the renderer's chain identity. The local renderer flushes
// this one chain, so the base digest only has to be a stable, valid digest of
// the lease identity; it never claims a forwarded predecessor.
func localChain(lease LocalLease) domain.LinuxRouteChain {
	sum := sha256.Sum256([]byte(lease.TenantID + "/" + lease.NodeID + "/" + lease.Namespace + "/" + lease.LeaseID))
	return domain.LinuxRouteChain{Table: lease.Table, Chain: lease.Chain, LeaseID: lease.LeaseID,
		BaseDigest: hex.EncodeToString(sum[:])}
}

func validLocalLease(nftPath string, lease LocalLease) bool {
	base := lease.BlockLease
	if !validNFTLease(nftPath, base) || base.Chain == base.HookChain || base.HookChain == "" {
		return false
	}
	return base.LeaseID != "" && base.Table != "" && base.Chain != "" && base.Device != 0 && base.Inode != 0
}

// localPolicyStructureValid proves the resolved output the renderer consumes is
// internally consistent: each route names an approved group and each group is
// valid for its family.
func localPolicyStructureValid(policy domain.LinuxLocalPolicy) bool {
	if policy.ProbeMark == 0 || len(policy.Classes) > maxLocalPolicyRenderClasses || len(policy.Routes) > maxLocalPolicyRoutes {
		return false
	}
	for _, group := range policy.Selectors {
		if !compiler.LinuxSelectorValid(domain.LinuxRoutedProgram{Selectors: []domain.LinuxSelectorGroup{group}}) {
			return false
		}
	}
	for _, route := range policy.Routes {
		if route.SelectorID == "" {
			// A fixed route marks straight to its egress and needs a mark.
			if route.Mark == 0 || route.Mask == 0 || route.Table == 0 {
				return false
			}
			continue
		}
		if _, ok := compiler.LinuxSelectorGroupOf(domain.LinuxRoutedProgram{Selectors: policy.Selectors}, route.SelectorID); !ok {
			return false
		}
	}
	return len(policy.Routes) != 0
}

const (
	maxLocalPolicyRenderClasses = 64
	maxLocalPolicyRoutes        = 512
)

// localSelectorStructure renders the idempotent selector group definitions for
// the OUTPUT policy. It always publishes each group's initial approved
// candidate so a reinstall after reboot reproduces the confirmed state.
func localSelectorStructure(policy domain.LinuxLocalPolicy, table string) ([]byte, error) {
	entries := make([]map[string]any, 0, len(policy.Selectors)*8)
	for _, group := range policy.Selectors {
		entries = append(entries, compiler.LinuxSelectorDefinitions(group, table)...)
		raw, err := json.Marshal(compiler.LinuxSelectorInitialElement(group, table, group.Initial))
		var add []map[string]any
		if err != nil || json.Unmarshal(raw, &add) != nil {
			return nil, ErrLocalPolicy
		}
		entries = append(entries, add...)
	}
	return json.Marshal(map[string]any{"nftables": entries})
}

// upgradeLocalHookChain atomically replaces the lease's filter-typed OUTPUT
// hook chain, which holds only the unconditional jump to the leased chain,
// with a route-typed chain of the same name, hook and priority.
func upgradeLocalHookChain(ctx context.Context, nftPath string, lease LocalLease) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := verifyNamespace(lease.BlockLease); err != nil {
		return err
	}
	chain := func(name string) map[string]any {
		return map[string]any{"family": "inet", "table": lease.Table, "name": name}
	}
	hook := chain(lease.HookChain)
	hook["type"], hook["hook"], hook["prio"], hook["policy"] = "route", "output", lease.Priority, "accept"
	batch, err := json.Marshal(map[string]any{"nftables": []any{
		map[string]any{"flush": map[string]any{"chain": chain(lease.HookChain)}},
		map[string]any{"delete": map[string]any{"chain": chain(lease.HookChain)}},
		map[string]any{"add": map[string]any{"chain": hook}},
		map[string]any{"add": map[string]any{"rule": map[string]any{"family": "inet", "table": lease.Table,
			"chain": lease.HookChain, "expr": []any{map[string]any{"jump": map[string]string{"target": lease.Chain}}}}}},
	}})
	if err != nil {
		return err
	}
	_, err = runNFT(ctx, nftPath, batch, "-j", "-f", "-")
	return err
}
