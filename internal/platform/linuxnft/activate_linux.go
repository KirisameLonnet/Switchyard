//go:build linux

package linuxnft

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"reflect"
	"runtime"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

type BlockObservation struct {
	Generation uint32 `json:"generation"`
	Digest     string `json:"observedDigest"`
	Installed  bool   `json:"installed"`
}

// ObserveBlock checks the live attachment and all managed rule expressions.
// Stable readback provides reconciliation evidence for an interrupted apply.
func ObserveBlock(ctx context.Context, nft string, lease BlockLease, program domain.LinuxBlockProgram) (BlockObservation, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return observeBlock(ctx, nft, lease, program)
}

// ActivateBlock uses the exact generation validated by PrepareBlock. The
// caller must hold the node's execution lock and recheck live authorization.
func ActivateBlock(ctx context.Context, nft string, lease BlockLease, program domain.LinuxBlockProgram, prepared BlockPreparation, expiry time.Time) (BlockObservation, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if !validBlockLease(nft, lease, program) {
		return BlockObservation{}, ErrLease
	}
	if prepared.Generation == 0 || prepared.BaseDigest != program.ExpectedBaseDigest {
		return BlockObservation{}, ErrDrift
	}
	if err := verifyNamespace(lease); err != nil {
		return BlockObservation{}, err
	}
	conn, err := openNFT(ctx)
	if err != nil {
		return BlockObservation{}, err
	}
	defer conn.Close()
	if !time.Now().Before(expiry) {
		return BlockObservation{}, context.DeadlineExceeded
	}
	if err := replaceBlockChain(conn, prepared.Generation, program); err != nil {
		return BlockObservation{}, err
	}
	observed, err := observeBlock(ctx, nft, lease, program)
	if err != nil {
		return BlockObservation{}, err
	}
	if !observed.Installed {
		return BlockObservation{}, ErrDrift
	}
	return observed, nil
}

func observeBlock(ctx context.Context, nft string, lease BlockLease, program domain.LinuxBlockProgram) (BlockObservation, error) {
	if !validBlockLease(nft, lease, program) {
		return BlockObservation{}, ErrLease
	}
	if err := verifyNamespace(lease); err != nil {
		return BlockObservation{}, err
	}
	conn, err := openNFT(ctx)
	if err != nil {
		return BlockObservation{}, err
	}
	defer conn.Close()
	before, err := readGeneration(conn)
	if err != nil {
		return BlockObservation{}, err
	}
	rules, err := runNFT(ctx, nft, nil, "-j", "--", "list", "ruleset")
	if err != nil {
		return BlockObservation{}, err
	}
	if err := checkAttachment(rules, lease, program.NFTVersion); err != nil {
		return BlockObservation{}, err
	}
	chain, err := runNFT(ctx, nft, nil, "-j", "--", "list", "chain", "inet", lease.Table, lease.Chain)
	if err != nil {
		return BlockObservation{}, err
	}
	installed, err := matchesBlockRules(program, chain)
	if err != nil {
		return BlockObservation{}, err
	}
	after, err := readGeneration(conn)
	if err != nil {
		return BlockObservation{}, err
	}
	if before != after {
		return BlockObservation{}, ErrDrift
	}
	digest := sha256.Sum256(chain)
	return BlockObservation{Generation: after, Digest: hex.EncodeToString(digest[:]), Installed: installed}, nil
}

func matchesBlockRules(program domain.LinuxBlockProgram, chain []byte) (bool, error) {
	expectedJSON, err := compiler.RenderLinuxBlockNFT(program)
	if err != nil {
		return false, ErrInvalidProgram
	}
	var expected struct {
		Nftables []struct {
			Add struct {
				Rule struct {
					Expr []map[string]any `json:"expr"`
				} `json:"rule"`
			} `json:"add"`
		} `json:"nftables"`
	}
	var live struct {
		Nftables []struct {
			Chain *struct {
				Family string `json:"family"`
				Table  string `json:"table"`
				Name   string `json:"name"`
			} `json:"chain"`
			Rule *struct {
				Family string           `json:"family"`
				Table  string           `json:"table"`
				Chain  string           `json:"chain"`
				Expr   []map[string]any `json:"expr"`
			} `json:"rule"`
		} `json:"nftables"`
	}
	if json.Unmarshal(expectedJSON, &expected) != nil || len(expected.Nftables) < 1 || json.Unmarshal(chain, &live) != nil {
		return false, ErrCapability
	}
	index := 0
	chainSeen := false
	for _, item := range live.Nftables {
		if item.Chain != nil {
			if chainSeen || item.Chain.Family != "inet" || item.Chain.Table != program.Table || item.Chain.Name != program.Chain {
				return false, nil
			}
			chainSeen = true
		}
		rule := item.Rule
		if rule == nil {
			continue
		}
		if rule.Family != "inet" || rule.Table != program.Table || rule.Chain != program.Chain || index >= len(expected.Nftables)-1 {
			return false, nil
		}
		wanted := expected.Nftables[index+1].Add.Rule.Expr
		normalizeHostPrefix(wanted)
		normalizeHostPrefix(rule.Expr)
		if !reflect.DeepEqual(rule.Expr, wanted) {
			return false, nil
		}
		index++
	}
	return chainSeen && index == len(expected.Nftables)-1, nil
}

func normalizeHostPrefix(expressions []map[string]any) {
	for _, expression := range expressions {
		match, _ := expression["match"].(map[string]any)
		right, _ := match["right"].(map[string]any)
		prefix, _ := right["prefix"].(map[string]any)
		address, _ := prefix["addr"].(string)
		bits, _ := prefix["len"].(float64)
		addr, err := netip.ParseAddr(address)
		if err == nil && len(right) == 1 && len(prefix) == 2 && bits == float64(addr.BitLen()) {
			match["right"] = addr.String()
		}
	}
}
