//go:build linux

package openwrt

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

// The DNS class sink is product-owned native state: a dummy device (or an
// empty, unaddressed bridge when dummy is unavailable), a private routing table
// holding only `default dev <device>`, and one RPDB rule per bound class mark.
// It exists so a class-marked upstream socket never reaches a real egress or
// the host default route even if the class OUTPUT chain is missing.
//
// It is created with `ip` and is therefore volatile: the agent rebuilds it with
// EnsureDNSClassSink at startup and on recovery, and every query re-reads it
// (ObserveDNSClassSink) before a marked socket is opened.

var ErrDNSClassSink = errors.New("DNS class sink is missing, changed or foreign")

// sinkIP runs `ip`; tests replace it.
var sinkIP = func(ctx context.Context, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "ip", args...)
	cmd.Dir, cmd.Stdout, cmd.Stderr = "/", &stdout, &stderr
	cmd.Env = []string{"LC_ALL=C", "PATH=/sbin:/bin:/usr/sbin:/usr/bin"}
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("ip %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

type sinkState struct {
	linkFound   bool
	ownedDevice bool
	up          bool
	routes      []sinkRoute
	rules       []sinkRule
	linkRaw     []byte
	foreignErr  error
}

type sinkRoute struct {
	Dst, Dev, Gateway, Type string
}

type sinkRule struct {
	Priority uint32 `json:"priority"`
	Mark     string `json:"fwmark"`
	Mask     string `json:"fwmask"`
	Table    string `json:"table"`
}

func readDNSClassSink(ctx context.Context, sink domain.DNSClassSink) (sinkState, error) {
	var state sinkState
	link, err := sinkIP(ctx, "-j", "-d", "link", "show", "dev", sink.Device)
	if err == nil {
		var links []struct {
			Flags    []string `json:"flags"`
			LinkInfo struct {
				Kind string `json:"info_kind"`
			} `json:"linkinfo"`
		}
		if json.Unmarshal(link, &links) != nil || len(links) != 1 {
			return state, ErrObservation
		}
		state.linkFound = true
		kind := links[0].LinkInfo.Kind
		switch kind {
		case "dummy":
			state.ownedDevice = true
		case "bridge":
			owned, err := isEmptyUnaddressedBridge(ctx, sink.Device)
			if err != nil {
				return state, ErrObservation
			}
			state.ownedDevice = owned
		}
		state.up = slices.Contains(links[0].Flags, "UP")
	}
	routes, err := sinkIP(ctx, "-j", "-4", "route", "show", "table", strconv.FormatUint(uint64(sink.Table), 10))
	if err != nil && strings.Contains(err.Error(), "FIB table does not exist") {
		routes, err = nil, nil // a table with no route does not exist yet
	}
	if err != nil {
		return state, ErrObservation
	}
	var rawRoutes []struct {
		Dst     string `json:"dst"`
		Dev     string `json:"dev"`
		Gateway string `json:"gateway"`
		Type    string `json:"type"`
	}
	if len(bytes.TrimSpace(routes)) != 0 && json.Unmarshal(routes, &rawRoutes) != nil {
		return state, ErrObservation
	}
	for _, r := range rawRoutes {
		state.routes = append(state.routes, sinkRoute{r.Dst, r.Dev, r.Gateway, r.Type})
	}
	rules, err := sinkIP(ctx, "-j", "-4", "rule", "show")
	if err != nil || json.Unmarshal(rules, &state.rules) != nil {
		return state, ErrObservation
	}
	return state, nil
}

func (s sinkState) routeOK(sink domain.DNSClassSink) bool {
	return len(s.routes) == 1 && s.routes[0].Dst == "default" && s.routes[0].Dev == sink.Device && s.routes[0].Gateway == "" &&
		(s.routes[0].Type == "" || s.routes[0].Type == "unicast")
}

func parseSinkMark(text string, absent uint32) (uint32, bool) {
	if text == "" {
		return absent, true
	}
	v, err := strconv.ParseUint(strings.TrimPrefix(text, "0x"), 16, 32)
	return uint32(v), err == nil
}

// ruleIs reports whether a rule sends exactly this mark to the sink table.
func (r sinkRule) is(sink domain.DNSClassSink, mark, mask uint32) bool {
	m, ok1 := parseSinkMark(r.Mark, 0)
	k, ok2 := parseSinkMark(r.Mask, 0xffffffff)
	return ok1 && ok2 && r.Mark != "" && r.Priority == sink.Priority && r.Table == strconv.FormatUint(uint64(sink.Table), 10) && m == mark && k == mask
}

// isEmptyUnaddressedBridge reports whether dev is a bridge with zero slave
// ports and no IPv4 addresses, so it is safe to treat as a product-owned sink
// device without risking takeover or deletion of a foreign bridge (e.g. br-lan).
func isEmptyUnaddressedBridge(ctx context.Context, dev string) (bool, error) {
	portsRaw, err := sinkIP(ctx, "-j", "link", "show", "master", dev)
	if err != nil {
		return false, err
	}
	if len(bytes.TrimSpace(portsRaw)) != 0 {
		var ports []json.RawMessage
		if json.Unmarshal(portsRaw, &ports) != nil {
			return false, ErrObservation
		}
		if len(ports) != 0 {
			return false, nil
		}
	}
	addrRaw, err := sinkIP(ctx, "-j", "-4", "addr", "show", "dev", dev)
	if err != nil {
		return false, err
	}
	if len(bytes.TrimSpace(addrRaw)) != 0 {
		var addrs []struct {
			AddrInfo []json.RawMessage `json:"addr_info"`
		}
		if json.Unmarshal(addrRaw, &addrs) != nil {
			return false, ErrObservation
		}
		for _, a := range addrs {
			if len(a.AddrInfo) != 0 {
				return false, nil
			}
		}
	}
	return true, nil
}

func isUnsupportedLinkType(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unknown device type") ||
		strings.Contains(msg, "operation not supported") ||
		strings.Contains(msg, "not supported")
}

// ObserveDNSClassSink verifies the whole sink for the given marks: an owned
// sink device (dummy or empty unaddressed bridge) that is up, a table with only
// the default route to it, and one exact rule per mark. Anything else at the
// sink priority is a foreign change.
func ObserveDNSClassSink(ctx context.Context, sink domain.DNSClassSink, marks []domain.DNSClassMarkRoute) error {
	state, err := readDNSClassSink(ctx, sink)
	if err != nil {
		return err
	}
	if !state.linkFound || !state.ownedDevice || !state.up || !state.routeOK(sink) {
		return ErrDNSClassSink
	}
	for _, mark := range marks {
		if !slices.ContainsFunc(state.rules, func(r sinkRule) bool { return r.is(sink, mark.Mark, mark.Mask) }) {
			return ErrDNSClassSink
		}
	}
	for _, rule := range state.rules {
		if rule.Priority == sink.Priority && !slices.ContainsFunc(marks, func(m domain.DNSClassMarkRoute) bool { return rule.is(sink, m.Mark, m.Mask) }) {
			return ErrDNSClassSink
		}
	}
	return nil
}

// ApplyDNSClassSink creates or completes the sink. It is idempotent and
// ordered: device, then table, then rules, so a rule never points at a missing
// device or table. A device, table or priority held by something that is not
// this sink is refused, never taken over.
func ApplyDNSClassSink(ctx context.Context, sink domain.DNSClassSink, marks []domain.DNSClassMarkRoute) error {
	state, err := readDNSClassSink(ctx, sink)
	if err != nil {
		return err
	}
	if state.linkFound && !state.ownedDevice || len(state.routes) != 0 && !state.routeOK(sink) {
		return ErrDNSClassSink
	}
	var stale []sinkRule
	for _, rule := range state.rules {
		if rule.Priority != sink.Priority || slices.ContainsFunc(marks, func(m domain.DNSClassMarkRoute) bool { return rule.is(sink, m.Mark, m.Mask) }) {
			continue
		}
		// A rule of the sink table with a mark is an earlier version of this sink;
		// anything else at the priority is foreign.
		if rule.Table != strconv.FormatUint(uint64(sink.Table), 10) || rule.Mark == "" {
			return ErrDNSClassSink
		}
		stale = append(stale, rule)
	}
	table := strconv.FormatUint(uint64(sink.Table), 10)
	steps := [][]string{}
	for _, rule := range stale {
		steps = append(steps, []string{"-4", "rule", "del", "priority", strconv.FormatUint(uint64(sink.Priority), 10), "fwmark", ruleMarkText(rule), "table", table})
	}
	if !state.linkFound {
		steps = append(steps, []string{"link", "add", sink.Device, "type", "dummy"})
	}
	if !state.linkFound || !state.up {
		steps = append(steps, []string{"link", "set", sink.Device, "up"})
	}
	if !state.routeOK(sink) {
		steps = append(steps, []string{"-4", "route", "replace", "default", "dev", sink.Device, "table", table})
	}
	for _, mark := range marks {
		if !slices.ContainsFunc(state.rules, func(r sinkRule) bool { return r.is(sink, mark.Mark, mark.Mask) }) {
			steps = append(steps, []string{"-4", "rule", "add", "priority", strconv.FormatUint(uint64(sink.Priority), 10),
				"fwmark", fmt.Sprintf("%#x/%#x", mark.Mark, mark.Mask), "table", table})
		}
	}
	for _, step := range steps {
		if _, err := sinkIP(ctx, step...); err != nil {
			if len(step) == 5 && step[0] == "link" && step[1] == "add" && step[3] == "type" && step[4] == "dummy" && isUnsupportedLinkType(err) {
				if _, fallbackErr := sinkIP(ctx, "link", "add", sink.Device, "type", "bridge", "stp_state", "0"); fallbackErr != nil {
					return fallbackErr
				}
				continue
			}
			return err
		}
	}
	return ObserveDNSClassSink(ctx, sink, marks)
}

// RemoveDNSClassSink removes what ApplyDNSClassSink made, rules first so no
// class mark selects a missing table. It never deletes a foreign device (nor a
// bridge with ports or IPv4 addresses), and is safe to repeat.
func RemoveDNSClassSink(ctx context.Context, sink domain.DNSClassSink, marks []domain.DNSClassMarkRoute) error {
	state, err := readDNSClassSink(ctx, sink)
	if err != nil {
		return err
	}
	var errs []error
	// With no marks given, every marked rule of the sink table at its priority goes.
	for _, rule := range state.rules {
		ours := rule.Priority == sink.Priority && rule.Table == strconv.FormatUint(uint64(sink.Table), 10) && rule.Mark != ""
		if ours && (len(marks) == 0 || slices.ContainsFunc(marks, func(m domain.DNSClassMarkRoute) bool { return rule.is(sink, m.Mark, m.Mask) })) {
			_, err := sinkIP(ctx, "-4", "rule", "del", "priority", strconv.FormatUint(uint64(sink.Priority), 10),
				"fwmark", ruleMarkText(rule), "table", strconv.FormatUint(uint64(sink.Table), 10))
			errs = append(errs, err)
		}
	}
	if state.routeOK(sink) {
		_, err := sinkIP(ctx, "-4", "route", "flush", "table", strconv.FormatUint(uint64(sink.Table), 10))
		errs = append(errs, err)
	}
	if state.linkFound && state.ownedDevice {
		_, err := sinkIP(ctx, "link", "del", sink.Device)
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func dnsClassSinkOf(gate *domain.OpenWrtDNSGate) *domain.DNSClassSink {
	if gate == nil || len(gate.UpstreamBindings) == 0 {
		return nil
	}
	return gate.UpstreamSink
}

func previousDNSClassSink(p PolicyPreparation) *domain.DNSClassSink {
	if p.Candidate.PreviousDNS == nil {
		return nil
	}
	return dnsClassSinkOf(p.Candidate.PreviousDNS.Gate)
}

// nextDNSClassSink resolves the candidate's own sink and class marks.
func nextDNSClassSink(p PolicyPreparation) (*domain.DNSClassSink, []domain.DNSClassMarkRoute, error) {
	marks, err := compilerDNSClassMarks(p.Candidate.Program)
	if err != nil || len(marks) == 0 {
		return nil, nil, err
	}
	return p.Candidate.Program.DNS.Gate.UpstreamSink, marks, nil
}

// activateWithDNSClassSink fixes the order that makes the fence real: the sink
// exists before the class chain, so there is never a moment where a class mark
// is effective and its sink is not. On failure the new sink is withdrawn unless
// the previous installation owns it; when the new policy no longer binds, the
// previous sink is withdrawn only after the class chain is gone.
func activateWithDNSClassSink(ctx context.Context, sink *domain.DNSClassSink, marks []domain.DNSClassMarkRoute,
	previous *domain.DNSClassSink, activate func() error,
) error {
	if sink != nil {
		if err := applyDNSClassSink(ctx, *sink, marks); err != nil {
			return err
		}
	}
	if err := activate(); err != nil {
		if sink != nil && (previous == nil || *previous != *sink) {
			err = errors.Join(err, removeDNSClassSink(ctx, *sink, nil))
		}
		return err
	}
	if previous != nil && (sink == nil || *previous != *sink) {
		return removeDNSClassSink(ctx, *previous, nil)
	}
	return nil
}

// Seams for ordering tests.
var (
	applyDNSClassSink     = ApplyDNSClassSink
	removeDNSClassSink    = RemoveDNSClassSink
	compilerDNSClassMarks = func(program domain.OpenWrtPolicyProgram) ([]domain.DNSClassMarkRoute, error) {
		return compiler.OpenWrtDNSClassMarks(program)
	}
)

func ruleMarkText(rule sinkRule) string {
	if rule.Mask == "" {
		return rule.Mark
	}
	return rule.Mark + "/" + rule.Mask
}

func candidateGate(p PolicyPreparation) *domain.OpenWrtDNSGate {
	if p.Candidate.Program.DNS == nil {
		return nil
	}
	return p.Candidate.Program.DNS.Gate
}
