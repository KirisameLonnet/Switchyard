//go:build linux

// Package linuxnft implements scoped Linux nftables operations for Switchyard.
package linuxnft

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"golang.org/x/sys/unix"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

const maxNativeObservation = 4 << 20

var ErrLease = errors.New("nftables forward chain lease could not be verified")
var ErrCapability = errors.New("nftables forwarding capability could not be verified")

// BlockLease is supplied by the trusted node configuration. The namespace
// device and inode bind the named scope to a specific local network namespace.
type BlockLease struct {
	TenantID  string `json:"tenantId"`
	NodeID    string `json:"nodeId"`
	Namespace string `json:"namespaceId"`
	Device    uint64 `json:"namespaceDevice"`
	Inode     uint64 `json:"namespaceInode"`
	LeaseID   string `json:"leaseId"`
	Table     string `json:"table"`
	Chain     string `json:"chain"`
	HookChain string `json:"hookChain"`
	Priority  int    `json:"hookPriority"`
}

type BlockPreparation struct {
	Generation uint32 `json:"generation"`
	BaseDigest string `json:"baseDigest"`
}

// PrepareBlock checks the native generation, rule semantics, and attachment
// before the node makes any changes. The renderer batch is generated from
// the same verified program and is used for the native syntax check.
func PrepareBlock(ctx context.Context, nftPath string, lease BlockLease, program domain.LinuxBlockProgram) (BlockPreparation, error) {
	if !validBlockLease(nftPath, lease, program) {
		return BlockPreparation{}, ErrLease
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := verifyNamespace(lease); err != nil {
		return BlockPreparation{}, err
	}
	conn, err := openNFT(ctx)
	if err != nil {
		return BlockPreparation{}, err
	}
	defer conn.Close()
	gen, err := readGeneration(conn)
	if err != nil {
		return BlockPreparation{}, err
	}
	if _, err := blockBatch(gen, program); err != nil {
		return BlockPreparation{}, err
	}
	rendererBatch, err := compiler.RenderLinuxBlockNFT(program)
	if err != nil || len(rendererBatch) > maxNativeObservation {
		return BlockPreparation{}, ErrInvalidProgram
	}
	rules, err := runNFT(ctx, nftPath, nil, "-j", "--", "list", "ruleset")
	if err != nil {
		return BlockPreparation{}, err
	}
	if err := checkAttachment(rules, lease, program.NFTVersion); err != nil {
		return BlockPreparation{}, err
	}
	before, err := runNFT(ctx, nftPath, nil, "-j", "--", "list", "chain", "inet", lease.Table, lease.Chain)
	if err != nil {
		return BlockPreparation{}, err
	}
	digest := sha256.Sum256(before)
	digestHex := hex.EncodeToString(digest[:])
	if digestHex != program.ExpectedBaseDigest {
		return BlockPreparation{}, ErrDrift
	}
	if _, err := runNFT(ctx, nftPath, rendererBatch, "-j", "--check", "-f", "-"); err != nil {
		return BlockPreparation{}, ErrCapability
	}
	after, err := readGeneration(conn)
	if err != nil {
		return BlockPreparation{}, err
	}
	if after != gen {
		return BlockPreparation{}, ErrDrift
	}
	return BlockPreparation{Generation: gen, BaseDigest: digestHex}, nil
}

func validBlockLease(nftPath string, lease BlockLease, program domain.LinuxBlockProgram) bool {
	return validNFTLease(nftPath, lease) &&
		lease.NodeID == program.NodeID && lease.Namespace == program.NetworkNamespaceID && lease.LeaseID == program.LeaseID &&
		lease.Table == program.Table && lease.Chain == program.Chain
}

func validNFTLease(nftPath string, lease BlockLease) bool {
	return filepath.IsAbs(nftPath) && filepath.Clean(nftPath) == nftPath &&
		validName(lease.LeaseID, 128) && validName(lease.Table, 255) && validName(lease.Chain, 255) &&
		validName(lease.HookChain, 255) && lease.HookChain != lease.Chain && lease.Device != 0 && lease.Inode != 0
}

func verifyNamespace(lease BlockLease) error {
	var namespace unix.Stat_t
	if err := unix.Stat("/proc/thread-self/ns/net", &namespace); err != nil ||
		uint64(namespace.Dev) != lease.Device || namespace.Ino != lease.Inode {
		return ErrLease
	}
	return nil
}

func runNFT(ctx context.Context, executable string, stdin []byte, arguments ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, transactionTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, arguments...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/usr/sbin"}
	cmd.Stdin = bytes.NewReader(stdin)
	out := &boundedOutput{}
	cmd.Stdout = out
	if err := cmd.Run(); err != nil {
		return nil, errors.Join(ErrUnavailable, err)
	}
	return out.content.Bytes(), nil
}

type boundedOutput struct{ content bytes.Buffer }

func (b *boundedOutput) Write(data []byte) (int, error) {
	if len(data) > maxNativeObservation-b.content.Len() {
		return 0, ErrCapability
	}
	return b.content.Write(data)
}

type nftObserved struct {
	Family  string            `json:"family"`
	Table   string            `json:"table"`
	Name    string            `json:"name"`
	Chain   string            `json:"chain"`
	Type    string            `json:"type"`
	Hook    string            `json:"hook"`
	Comment string            `json:"comment"`
	Policy  string            `json:"policy"`
	Prio    *int              `json:"prio"`
	Handle  uint64            `json:"handle"`
	Expr    []json.RawMessage `json:"expr"`
}

func checkAttachment(ruleset []byte, lease BlockLease, version string) error {
	return checkChainAttachment(ruleset, lease, version, "forward")
}

// ErrLeaseHookType reports an OUTPUT hook chain that is otherwise a valid
// lease but is filter-typed. The kernel re-routes a local packet after a mark
// change only in a route-typed chain, so a filter-typed OUTPUT hook silently
// ignores every local mark.
var ErrLeaseHookType = errors.New("nftables OUTPUT hook chain is not route-typed")

// checkChainAttachment verifies the lease. The OUTPUT hook must be route-typed;
// every other hook is filter-typed.
func checkChainAttachment(ruleset []byte, lease BlockLease, version, hook string) error {
	if hook != "output" {
		return checkChainAttachmentType(ruleset, lease, version, hook, "filter")
	}
	err := checkChainAttachmentType(ruleset, lease, version, hook, "route")
	// Only a hook chain that holds nothing but the jump may be replaced; any
	// other content belongs to someone else and is never discarded.
	if err != nil && checkChainAttachmentType(ruleset, lease, version, hook, "filter") == nil &&
		hookChainRuleCount(ruleset, lease) == 1 {
		return ErrLeaseHookType
	}
	return err
}

func hookChainRuleCount(ruleset []byte, lease BlockLease) int {
	var result struct {
		Nftables []map[string]nftObserved `json:"nftables"`
	}
	if json.Unmarshal(ruleset, &result) != nil {
		return -1
	}
	count := 0
	for _, entry := range result.Nftables {
		if rule, ok := entry["rule"]; ok && rule.Family == "inet" && rule.Table == lease.Table && rule.Chain == lease.HookChain {
			count++
		}
	}
	return count
}

func checkChainAttachmentType(ruleset []byte, lease BlockLease, version, hook, hookType string) error {
	var result struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal(ruleset, &result) != nil || len(result.Nftables) == 0 {
		return ErrCapability
	}
	versionOK, targetOK, hookOK, firstHookRule := false, false, false, false
	references := 0
	for _, entry := range result.Nftables {
		if len(entry) != 1 {
			return ErrCapability
		}
		if raw, ok := entry["metainfo"]; ok {
			var meta struct {
				Version string `json:"version"`
				Schema  int    `json:"json_schema_version"`
			}
			if versionOK || json.Unmarshal(raw, &meta) != nil || meta.Schema != 1 ||
				meta.Version != strings.TrimPrefix(version, "v") {
				return ErrCapability
			}
			versionOK = true
			continue
		}
		for kind, raw := range entry {
			if kind == "flowtable" {
				return ErrCapability
			}
			var item nftObserved
			if json.Unmarshal(raw, &item) != nil {
				return ErrCapability
			}
			if item.Family != "inet" || item.Table != lease.Table {
				continue
			}
			references += countChainReferences(raw, lease.Chain)
			switch {
			case kind == "chain" && item.Name == lease.Chain:
				if targetOK || item.Type != "" || item.Hook != "" || item.Policy != "" || item.Prio != nil ||
					item.Handle == 0 || item.Comment != "switchyard:"+lease.LeaseID {
					return ErrLease
				}
				targetOK = true
			case kind == "chain" && item.Name == lease.HookChain:
				if hookOK || item.Type != hookType || item.Hook != hook || item.Policy != "accept" ||
					item.Prio == nil || *item.Prio != lease.Priority || item.Handle == 0 {
					return ErrLease
				}
				hookOK = true
			case kind == "rule" && item.Chain == lease.HookChain && !firstHookRule:
				if len(item.Expr) != 1 || !unconditionalJump(item.Expr[0], lease.Chain) {
					return ErrLease
				}
				firstHookRule = true
			}
		}
	}
	if !versionOK {
		return ErrCapability
	}
	if !targetOK || !hookOK || !firstHookRule || references != 1 {
		return ErrLease
	}
	return nil
}

func unconditionalJump(raw json.RawMessage, chain string) bool {
	var expr map[string]map[string]string
	return json.Unmarshal(raw, &expr) == nil && len(expr) == 1 && len(expr["jump"]) == 1 && expr["jump"]["target"] == chain
}

func countChainReferences(raw json.RawMessage, chain string) int {
	var value any
	if json.Unmarshal(raw, &value) != nil {
		return 0
	}
	return countRefs(value, chain)
}

func countRefs(value any, chain string) int {
	count := 0
	switch member := value.(type) {
	case map[string]any:
		for key, child := range member {
			if key == "jump" || key == "goto" {
				target, ok := child.(map[string]any)
				if ok && target["target"] == chain {
					count++
				}
			}
			count += countRefs(child, chain)
		}
	case []any:
		for _, child := range member {
			count += countRefs(child, chain)
		}
	}
	return count
}
