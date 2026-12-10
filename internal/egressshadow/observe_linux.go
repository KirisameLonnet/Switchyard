//go:build linux

package egressshadow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"time"

	"switchyard/internal/domain"
)

var ErrNativeProbe = errors.New("native egress observation failed")

// MarkSource reads the node's live ruleset. It is a function so a test can
// supply the exact native document without running nft.
type MarkSource func(context.Context) ([]byte, error)

// EgressResolver names the published egress a native egress device implements.
// Native names are ephemeral, so an unknown device stays unknown instead of
// being compared against a candidate by coincidental name.
type EgressResolver func(nativeName string) (string, bool)

// Probe is one forwarded flow the node measures. Device is the ingress the
// traffic arrives on; the mark is never supplied by the caller, because the
// point of the measurement is which egress the live node actually selects.
type Probe struct {
	Device      string
	Source      netip.Addr
	Destination netip.Addr
	// Table is the table the operator expects the node to use. It is not sent to
	// the kernel: the node's own rules decide the table, and a lookup pinned to
	// an expected table could not report a policy that selects another one.
	Table uint32
}

// ObserveProbe reads the live egress for one forwarded flow. The mark comes from
// the node's own nftables ruleset and the path from a kernel FIB lookup, so the
// result is evidence of native behaviour. A read that cannot prove both is an
// error: the caller reports the class unknown instead of matching it.
func ObserveProbe(ctx context.Context, probe Probe, resolve EgressResolver) (domain.ShadowActualEgress, error) {
	return ObserveProbeWith(ctx, probe, nftRuleset, resolve)
}

// ObserveProbeWith is ObserveProbe with an injectable ruleset source. Only the
// read is injected; the FIB lookup stays a real kernel lookup.
func ObserveProbeWith(ctx context.Context, probe Probe, source MarkSource, resolve EgressResolver) (domain.ShadowActualEgress, error) {
	if ctx == nil || source == nil || resolve == nil || probe.Device == "" || !probe.Source.IsValid() || !probe.Destination.IsValid() ||
		probe.Source.BitLen() != probe.Destination.BitLen() || !probe.Source.Is4() || probe.Table == 0 {
		return domain.ShadowActualEgress{}, ErrNativeProbe
	}
	// The index is read from the thread's own namespace: the net package caches
	// interfaces from the namespace the process started in, so it would name the
	// wrong device after a namespace switch.
	// The index comes from the thread's own namespace. The net package caches the
	// interface table of the namespace the process started in, so it would name
	// the wrong device after a namespace switch.
	ingress, err := linkIndex(probe.Device)
	if err != nil {
		return domain.ShadowActualEgress{}, err
	}
	ruleset, err := source(ctx)
	if err != nil {
		return domain.ShadowActualEgress{}, err
	}
	mark, err := MarkForDevice(ruleset, probe.Device)
	if err != nil {
		return domain.ShadowActualEgress{}, err
	}
	// The lookup reads the egress the kernel selects under the node's own rule
	// and table. It is a selection, not a lease match: the report says what
	// happens now, not what was authorized.
	selected, err := selectEgress(ctx, probe.Source, probe.Destination, mark, ingress)
	if err != nil {
		return domain.ShadowActualEgress{}, err
	}
	egressID, ok := resolve(selected.Egress)
	if !ok || egressID == "" {
		return domain.ShadowActualEgress{}, fmt.Errorf("%w: %s names no published egress", ErrNativeProbe, selected.Egress)
	}
	// Table stays unset: for a forwarded flow the kernel resolves the route as
	// an input lookup and reports the covering table rather than the policy table
	// the rule selected. The egress device and the mark are the proven facts, so
	// a table number here would be invented.
	return domain.ShadowActualEgress{EgressID: egressID, NativeName: selected.Egress,
		Mark: mark, Probe: "nft-mark+kernel-route"}, nil
}

// nftRuleset reads the whole ruleset. It only reads: a shadow run never issues a
// native write, and this is the same command an operator would run.
func nftRuleset(ctx context.Context) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "nft", "-j", "list", "ruleset")
	cmd.Env = []string{"LC_ALL=C"}
	out, err := cmd.Output()
	if err != nil || len(out) == 0 || len(out) > 8<<20 {
		return nil, fmt.Errorf("%w: %v", ErrNativeProbe, err)
	}
	return out, nil
}

// nftDocument is the part of nft's JSON output the mark derivation reads. nft
// emits one object per rule; every other object kind is ignored.
type nftDocument struct {
	Nftables []struct {
		Rule *nftRule `json:"rule"`
	} `json:"nftables"`
}

type nftRule struct {
	Family string     `json:"family"`
	Table  string     `json:"table"`
	Chain  string     `json:"chain"`
	Expr   []nftEntry `json:"expr"`
}

type nftEntry struct {
	Match  *nftMatch  `json:"match,omitempty"`
	Mangle *nftMangle `json:"mangle,omitempty"`
}

type nftMatch struct {
	Op    string          `json:"op"`
	Left  nftSelector     `json:"left"`
	Right json.RawMessage `json:"right"`
}

// nftSelector is one side of a match: either a payload field, a meta key or a
// constant. Only the meta keys that select traffic by device are interpreted.
type nftSelector struct {
	Meta *struct {
		Key string `json:"key"`
	} `json:"meta,omitempty"`
	Payload *struct {
		Field string `json:"field"`
	} `json:"payload,omitempty"`
}

type nftMangle struct {
	Key   nftSelector     `json:"key"`
	Value json.RawMessage `json:"value"`
}

// MarkForDevice returns the mark the node's ruleset sets for traffic whose
// ingress or egress is the device. A ruleset that sets no such mark proves the
// unmarked path, so the result is zero and no error. Conflicting marks are an
// error: choosing one would invent a decision the node does not make.
func MarkForDevice(ruleset []byte, device string) (uint32, error) {
	if device == "" || len(ruleset) == 0 {
		return 0, ErrNativeProbe
	}
	var document nftDocument
	if json.Unmarshal(ruleset, &document) != nil {
		return 0, ErrNativeProbe
	}
	found := make(map[uint32]bool)
	for _, object := range document.Nftables {
		if object.Rule == nil || object.Rule.Family == "" || object.Rule.Table == "" {
			continue
		}
		if !matchesDevice(object.Rule.Expr, device) {
			continue
		}
		mark, ok := markOf(object.Rule.Expr)
		if ok {
			found[mark] = true
		}
	}
	switch len(found) {
	case 0:
		// No rule marks this device's traffic, so the unmarked table decides.
		return 0, nil
	case 1:
		for mark := range found {
			return mark, nil
		}
	}
	return 0, fmt.Errorf("%w: several marks for %s", ErrNativeProbe, device)
}

// matchesDevice reports whether a rule selects traffic by this device. A device
// match names iifname, oifname, iif or oif and must compare equal to the device
// or include it in a set; a negation is not a selection.
func matchesDevice(entries []nftEntry, device string) bool {
	for _, entry := range entries {
		if entry.Match == nil || entry.Match.Op != "==" || entry.Match.Left.Meta == nil {
			continue
		}
		switch entry.Match.Left.Meta.Key {
		case "iifname", "oifname", "iif", "oif":
		default:
			continue
		}
		names, ok := deviceNames(entry.Match.Right)
		for _, name := range names {
			if ok && name == device {
				return true
			}
		}
	}
	return false
}

func deviceNames(raw json.RawMessage) ([]string, bool) {
	var single string
	if json.Unmarshal(raw, &single) == nil {
		return []string{single}, true
	}
	var many []string
	if json.Unmarshal(raw, &many) == nil {
		return many, true
	}
	return nil, false
}

// markOf returns the mark a rule assigns. nft renders an assignment as a mangle
// of the meta mark key with a numeric value.
func markOf(entries []nftEntry) (uint32, bool) {
	for _, entry := range entries {
		if entry.Mangle == nil || entry.Mangle.Key.Meta == nil || entry.Mangle.Key.Meta.Key != "mark" {
			continue
		}
		var mark uint32
		if json.Unmarshal(entry.Mangle.Value, &mark) == nil {
			return mark, true
		}
	}
	return 0, false
}
