//go:build linux

package linuxnft

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"runtime"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

var ErrFailClosedDrift = errors.New("offline fail-closed guard does not match the owned native chains")

// RoutedFailClosedObservation is the native readback of the temporary guard.
type RoutedFailClosedObservation struct {
	Generation       uint32 `json:"generation"`
	ForwardingDigest string `json:"forwardingSha256"`
	PreroutingDigest string `json:"preroutingSha256"`
}

// ActivateRoutedFailClosed atomically flushes both leased chains and installs
// an unconditional forwarding drop. It keeps unclassified forwarded traffic
// blocked when an offline restore cannot verify or install its artifact.
func ActivateRoutedFailClosed(ctx context.Context, nftPath, tenant string, lease RoutedLease) (RoutedFailClosedObservation, error) {
	var empty RoutedFailClosedObservation
	if ctx == nil || tenant == "" || !validFailClosedLease(nftPath, lease) ||
		lease.Prerouting.TenantID != tenant || lease.Forwarding.TenantID != tenant {
		return empty, ErrLease
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := verifyNamespace(lease.Prerouting); err != nil {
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
	ruleset, err := runNFT(ctx, nftPath, nil, "-j", "--", "list", "ruleset")
	if err != nil {
		return empty, err
	}
	version, err := rulesetVersion(ruleset)
	if err != nil || checkChainAttachment(ruleset, lease.Prerouting, version, "prerouting") != nil ||
		checkChainAttachment(ruleset, lease.Forwarding, version, "forward") != nil {
		return empty, errors.Join(ErrLease, err)
	}
	rule, err := encodeDropAllRule(lease.Forwarding.Table, lease.Forwarding.Chain)
	if err != nil {
		return empty, ErrInvalidProgram
	}
	start, flushPre, err := replaceChainMessages(generation, lease.Prerouting.Table, lease.Prerouting.Chain)
	if err != nil {
		return empty, ErrInvalidProgram
	}
	_, flushForward, err := replaceChainMessages(generation, lease.Forwarding.Table, lease.Forwarding.Chain)
	if err != nil {
		return empty, ErrInvalidProgram
	}
	batch := []netlink.Message{start, flushPre, flushForward, appendRuleMessage(rule), batchBoundary(unix.NFNL_MSG_BATCH_END, nil)}
	if err := sendBatch(conn, batch); err != nil {
		return empty, errors.Join(ErrDrift, err)
	}
	after, err := readGeneration(conn)
	if err != nil {
		return empty, err
	}
	return observeFailClosed(ctx, nftPath, lease, after, true)
}

// ClearRoutedFailClosed removes only the exact single-drop guard. Empty chains
// are already clear; any other content is left untouched and reported as drift.
func ClearRoutedFailClosed(ctx context.Context, nftPath string, lease RoutedLease) (bool, error) {
	if ctx == nil || !validFailClosedLease(nftPath, lease) {
		return false, ErrLease
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := verifyNamespace(lease.Prerouting); err != nil {
		return false, err
	}
	installed, empty, err := inspectFailClosed(ctx, nftPath, lease)
	if err != nil || empty {
		return false, err
	}
	if !installed {
		return false, ErrFailClosedDrift
	}
	conn, err := openNFT(ctx)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	generation, err := readGeneration(conn)
	if err != nil {
		return false, err
	}
	start, flushPre, err := replaceChainMessages(generation, lease.Prerouting.Table, lease.Prerouting.Chain)
	if err != nil {
		return false, ErrInvalidProgram
	}
	_, flushForward, err := replaceChainMessages(generation, lease.Forwarding.Table, lease.Forwarding.Chain)
	if err != nil {
		return false, ErrInvalidProgram
	}
	if err := sendBatch(conn, []netlink.Message{start, flushPre, flushForward, batchBoundary(unix.NFNL_MSG_BATCH_END, nil)}); err != nil {
		return false, errors.Join(ErrDrift, err)
	}
	installed, empty, err = inspectFailClosed(ctx, nftPath, lease)
	if err != nil || installed || !empty {
		return false, errors.Join(ErrFailClosedDrift, err)
	}
	return true, nil
}

// RoutedChainsEmpty reports whether both leased chains contain no rules.
func RoutedChainsEmpty(ctx context.Context, nftPath string, lease RoutedLease) (bool, error) {
	if ctx == nil || !validFailClosedLease(nftPath, lease) {
		return false, ErrLease
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := verifyNamespace(lease.Prerouting); err != nil {
		return false, err
	}
	_, empty, err := inspectFailClosed(ctx, nftPath, lease)
	return empty, err
}

func validFailClosedLease(nftPath string, lease RoutedLease) bool {
	in, out := lease.Prerouting, lease.Forwarding
	return validNFTLease(nftPath, in) && validNFTLease(nftPath, out) && in.Table == out.Table &&
		in.NodeID != "" && in.NodeID == out.NodeID && in.Namespace != "" && in.Namespace == out.Namespace &&
		in.Chain != out.Chain && in.HookChain != out.HookChain
}

func observeFailClosed(ctx context.Context, nftPath string, lease RoutedLease, generation uint32, requireInstalled bool,
) (RoutedFailClosedObservation, error) {
	var empty RoutedFailClosedObservation
	installed, _, err := inspectFailClosed(ctx, nftPath, lease)
	if err != nil || requireInstalled && !installed {
		return empty, errors.Join(ErrFailClosedDrift, err)
	}
	prerouting, err := listRoutedChain(ctx, nftPath, lease.Prerouting)
	if err != nil {
		return empty, err
	}
	forwarding, err := listRoutedChain(ctx, nftPath, lease.Forwarding)
	if err != nil {
		return empty, err
	}
	pre := sha256.Sum256(prerouting)
	forward := sha256.Sum256(forwarding)
	return RoutedFailClosedObservation{Generation: generation,
		PreroutingDigest: hex.EncodeToString(pre[:]), ForwardingDigest: hex.EncodeToString(forward[:])}, nil
}

// inspectFailClosed reads both chains and returns whether the exact
// single-drop guard is installed and whether both chains are empty.
func inspectFailClosed(ctx context.Context, nftPath string, lease RoutedLease) (bool, bool, error) {
	prerouting, err := listRoutedChain(ctx, nftPath, lease.Prerouting)
	if err != nil {
		return false, false, err
	}
	forwarding, err := listRoutedChain(ctx, nftPath, lease.Forwarding)
	if err != nil {
		return false, false, err
	}
	preRules, err := chainRules(prerouting)
	if err != nil {
		return false, false, err
	}
	forwardRules, err := chainRules(forwarding)
	if err != nil {
		return false, false, err
	}
	if len(preRules) == 0 && len(forwardRules) == 0 {
		return false, true, nil
	}
	if len(preRules) != 0 || len(forwardRules) != 1 {
		return false, false, nil
	}
	rule := forwardRules[0]
	if rule.Comment != "" || len(rule.Expr) != 1 || !bytes.Contains(rule.Expr[0], []byte(`"drop"`)) {
		return false, false, nil
	}
	return true, false, nil
}

type failClosedRule struct {
	Comment string            `json:"comment"`
	Expr    []json.RawMessage `json:"expr"`
}

func chainRules(raw []byte) ([]failClosedRule, error) {
	var result struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal(raw, &result) != nil || len(result.Nftables) == 0 {
		return nil, ErrCapability
	}
	var rules []failClosedRule
	for _, entry := range result.Nftables {
		if len(entry) != 1 {
			return nil, ErrCapability
		}
		if _, ok := entry["metainfo"]; ok {
			continue
		}
		if _, ok := entry["chain"]; ok {
			continue
		}
		rawRule, ok := entry["rule"]
		if !ok {
			return nil, ErrCapability
		}
		var rule failClosedRule
		if json.Unmarshal(rawRule, &rule) != nil {
			return nil, ErrCapability
		}
		rules = append(rules, rule)
	}
	return rules, nil
}

func rulesetVersion(raw []byte) (string, error) {
	var result struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal(raw, &result) != nil {
		return "", ErrCapability
	}
	for _, entry := range result.Nftables {
		meta, ok := entry["metainfo"]
		if !ok {
			continue
		}
		var info struct {
			Version string `json:"version"`
			Schema  int    `json:"json_schema_version"`
		}
		if json.Unmarshal(meta, &info) != nil || info.Schema != 1 || info.Version == "" {
			return "", ErrCapability
		}
		return info.Version, nil
	}
	return "", ErrCapability
}

func encodeDropAllRule(table, chain string) ([]byte, error) {
	if !validName(table, 255) || !validName(chain, 255) {
		return nil, ErrInvalidProgram
	}
	rule := nftAttributes()
	rule.String(unix.NFTA_RULE_TABLE, table)
	rule.String(unix.NFTA_RULE_CHAIN, chain)
	rule.Nested(unix.NFTA_RULE_EXPRESSIONS, func(list *netlink.AttributeEncoder) error {
		appendVerdict(list, dropVerdict)
		return nil
	})
	return rule.Encode()
}
