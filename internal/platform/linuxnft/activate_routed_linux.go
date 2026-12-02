//go:build linux

package linuxnft

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/netip"
	"reflect"
	"runtime"
	"time"

	"github.com/mdlayher/netlink"

	"switchyard/internal/domain"
)

type RoutedChainObservation struct {
	Digest    string `json:"digest"`
	Installed bool   `json:"installed"`
}

type RoutedNFTObservation struct {
	Generation         uint32                 `json:"generation"`
	Prerouting         RoutedChainObservation `json:"prerouting"`
	Forwarding         RoutedChainObservation `json:"forwarding"`
	AttachmentConflict string                 `json:"attachmentConflict,omitempty"`
}

func ObserveRouted(ctx context.Context, nftPath, tenant string, lease RoutedLease, program domain.LinuxRoutedProgram) (RoutedNFTObservation, error) {
	return observeRoutedWithComment(ctx, nftPath, tenant, lease, program, "")
}

func observeRoutedWithComment(ctx context.Context, nftPath, tenant string, lease RoutedLease, program domain.LinuxRoutedProgram,
	comment string,
) (RoutedNFTObservation, error) {
	var empty RoutedNFTObservation
	attachments, err := routedAttachments(nftPath, tenant, lease, program)
	if ctx == nil || err != nil {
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
	attachments[1].comment = comment
	return observeRouted(ctx, conn, nftPath, program.NFTVersion, attachments)
}

func observeRouted(ctx context.Context, conn *netlink.Conn, nftPath, version string, attachments [2]routedAttachment) (RoutedNFTObservation, error) {
	var empty RoutedNFTObservation
	generation, err := readGeneration(conn)
	if err != nil {
		return empty, err
	}
	rules, err := runNFT(ctx, nftPath, nil, "-j", "-t", "--", "list", "ruleset")
	if err != nil {
		return empty, err
	}
	var state [2]RoutedChainObservation
	for index, a := range attachments {
		if err := checkChainAttachment(rules, a.lease, version, a.hook); err != nil {
			if errors.Is(err, ErrLease) {
				after, readErr := readGeneration(conn)
				if readErr != nil || after != generation {
					return empty, ErrDrift
				}
				return RoutedNFTObservation{Generation: generation, AttachmentConflict: a.hook}, err
			}
			return empty, err
		}
		raw, err := a.readChain(ctx, nftPath)
		if err != nil {
			return empty, err
		}
		installed, err := matchesRoutedRules(a, raw)
		if err != nil {
			return empty, err
		}
		state[index] = RoutedChainObservation{Digest: routedChainDigest(raw), Installed: installed}
	}
	after, err := readGeneration(conn)
	if err != nil || generation != after {
		return empty, ErrDrift
	}
	return RoutedNFTObservation{Generation: generation, Prerouting: state[0], Forwarding: state[1]}, nil
}

// ActivateRoutedForwarding is the first write. It requires both exact base
// chains and leaves ingress classification untouched.
func ActivateRoutedForwarding(ctx context.Context, nftPath, tenant string, lease RoutedLease, program domain.LinuxRoutedProgram,
	observed RoutedNFTObservation, expiry time.Time,
) (RoutedNFTObservation, error) {
	if observed.Prerouting.Digest != program.Prerouting.BaseDigest || observed.Forwarding.Digest != program.Forwarding.BaseDigest {
		return RoutedNFTObservation{}, ErrDrift
	}
	return activateRoutedChain(ctx, nftPath, tenant, lease, program, observed, expiry, installForwarding, "")
}

// ActivateRoutedPrerouting requires the forwarding readback saved by the
// caller before enabling ingress classification.
func ActivateRoutedPrerouting(ctx context.Context, nftPath, tenant string, lease RoutedLease, program domain.LinuxRoutedProgram,
	observed RoutedNFTObservation, guardDigest string, expiry time.Time,
) (RoutedNFTObservation, error) {
	if observed.Prerouting.Digest != program.Prerouting.BaseDigest || !observed.Forwarding.Installed ||
		guardDigest == "" || observed.Forwarding.Digest != guardDigest {
		return RoutedNFTObservation{}, ErrDrift
	}
	return activateRoutedChain(ctx, nftPath, tenant, lease, program, observed, expiry, installPrerouting, "")
}

func activateRoutedChain(ctx context.Context, nftPath, tenant string, lease RoutedLease, program domain.LinuxRoutedProgram,
	observed RoutedNFTObservation, expiry time.Time, stage routeStage, comment string,
) (RoutedNFTObservation, error) {
	var empty RoutedNFTObservation
	if ctx == nil {
		return empty, ErrLease
	}
	attachments, err := routedAttachments(nftPath, tenant, lease, program)
	if err != nil {
		return empty, err
	}
	attachments[1].comment = comment
	messages, err := routedBatchWithComment(observed.Generation, program, stage, comment)
	if err != nil {
		return empty, err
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
	if !time.Now().Before(expiry) || ctx.Err() != nil {
		return empty, context.DeadlineExceeded
	}
	// The kernel checks the exact generation of the observation that the
	// caller approved. A newer generation cannot inherit the old evidence.
	if err := sendBatch(conn, messages); err != nil {
		return empty, err
	}
	state, err := observeRouted(ctx, conn, nftPath, program.NFTVersion, attachments)
	if err != nil {
		return empty, err
	}
	if stage == installForwarding && (!state.Forwarding.Installed || state.Prerouting.Digest != observed.Prerouting.Digest) ||
		stage == installPrerouting && (!state.Prerouting.Installed || state.Forwarding.Digest != observed.Forwarding.Digest) {
		return empty, ErrDrift
	}
	return state, nil
}

type observedRoutedRule struct {
	Family  string           `json:"family"`
	Table   string           `json:"table"`
	Chain   string           `json:"chain"`
	Comment string           `json:"comment"`
	Expr    []map[string]any `json:"expr"`
}

func matchesRoutedRules(a routedAttachment, raw []byte) (bool, error) {
	if len(a.batch) == 0 {
		live, err := readRoutedRules(raw)
		return len(live) == 0 && err == nil, err
	}
	expected, err := renderedRoutedRules(a.batch)
	if err != nil {
		return false, err
	}
	live, err := readRoutedRules(raw)
	if err != nil || len(expected) != len(live) {
		return false, err
	}
	for index, rule := range live {
		wanted := expected[index]
		wanted.Comment = a.comment
		normalizeRouteRule(wanted.Expr)
		normalizeRouteRule(rule.Expr)
		if !reflect.DeepEqual(rule, wanted) {
			return false, nil
		}
	}
	return true, nil
}

func renderedRoutedRules(batch []byte) ([]observedRoutedRule, error) {
	var expected struct {
		Nftables []struct {
			Add struct {
				Rule observedRoutedRule `json:"rule"`
			} `json:"add"`
		} `json:"nftables"`
	}
	if json.Unmarshal(batch, &expected) != nil || len(expected.Nftables) == 0 {
		return nil, ErrCapability
	}
	rules := make([]observedRoutedRule, 0, len(expected.Nftables)-1)
	for _, entry := range expected.Nftables[1:] {
		rules = append(rules, entry.Add.Rule)
	}
	return rules, nil
}

func readRoutedRules(raw []byte) ([]observedRoutedRule, error) {
	var live struct {
		Nftables []struct {
			Rule *observedRoutedRule `json:"rule"`
		} `json:"nftables"`
	}
	if json.Unmarshal(raw, &live) != nil {
		return nil, ErrCapability
	}
	rules := make([]observedRoutedRule, 0, len(live.Nftables))
	for _, entry := range live.Nftables {
		if entry.Rule != nil {
			rules = append(rules, *entry.Rule)
		}
	}
	return rules, nil
}

func normalizeRouteRule(expr []map[string]any) {
	for _, statement := range expr {
		match, _ := statement["match"].(map[string]any)
		right, _ := match["right"].(map[string]any)
		prefix, _ := right["prefix"].(map[string]any)
		address, _ := prefix["addr"].(string)
		bits, _ := prefix["len"].(float64)
		addr, err := netip.ParseAddr(address)
		if err == nil && len(right) == 1 && len(prefix) == 2 && match["op"] == "==" && bits == float64(addr.BitLen()) {
			match["right"] = addr.String()
		}
		normalizeSetMark(statement)
	}
}

// libnftables may include bits set by OR in the preceding AND mask.
// Removing only those bits preserves the exact assignment on any input.
func normalizeSetMark(statement map[string]any) {
	mangle, _ := statement["mangle"].(map[string]any)
	metadata := map[string]any{"meta": map[string]any{"key": "mark"}}
	if !reflect.DeepEqual(mangle["key"], metadata) {
		return
	}
	value, _ := mangle["value"].(map[string]any)
	or, _ := value["|"].([]any)
	if len(value) != 1 || len(or) != 2 {
		return
	}
	preserved, _ := or[0].(map[string]any)
	and, _ := preserved["&"].([]any)
	if len(preserved) != 1 || len(and) != 2 || !reflect.DeepEqual(and[0], metadata) {
		return
	}
	mask, maskOK := and[1].(float64)
	set, setOK := or[1].(float64)
	if maskOK && setOK && mask >= 0 && mask <= math.MaxUint32 && set >= 0 && set <= math.MaxUint32 &&
		mask == math.Trunc(mask) && set == math.Trunc(set) {
		and[1] = float64(uint32(mask) &^ uint32(set))
	}
}
