package pf

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// ErrPF reports an observation the PF evidence cannot prove.
var ErrPF = errors.New("pf egress observation failed")

// Snapshot is the node state the read-only evidence describes.
type Snapshot struct {
	Rules  []Rule
	Tables map[string]*Table
	// TableErrors holds why a referenced table could not be read.
	TableErrors map[string]string
	Routes      []Route
	Ifaces      map[string]*Iface
}

// Probe is one forwarded flow: Device is the ingress interface.
type Probe struct {
	Device      string
	Source      netip.Addr
	Destination netip.Addr
}

// Result is a proven egress.
type Result struct {
	// Egress is the native interface the flow leaves through.
	Egress  string
	Gateway string
	// Rule is the PF rule that fixed the egress, 0 when the routing table did.
	Rule int
	// Via is "route-to" or "route".
	Via string
}

type tri int

const (
	no tri = iota
	yes
	maybe
)

type outcome struct {
	kind   string // "route-to", "route", "block", "unknown"
	iface  string
	gw     string
	reason string
	rule   int
}

func (o outcome) key() string {
	switch o.kind {
	case "route-to":
		return "route-to:" + o.iface + ":" + o.gw
	case "unknown":
		return "unknown:" + o.reason
	}
	return o.kind
}

func (o outcome) String() string {
	switch o.kind {
	case "route-to":
		return fmt.Sprintf("rule %d route-to %s %s", o.rule, o.iface, o.gw)
	case "route":
		if o.rule == 0 {
			return "the routing table"
		}
		return fmt.Sprintf("rule %d then the routing table", o.rule)
	case "block":
		return fmt.Sprintf("rule %d blocks", o.rule)
	}
	return fmt.Sprintf("rule %d: %s", o.rule, o.reason)
}

type outcomeSet struct {
	order []string
	byKey map[string]outcome
}

func newSet(o outcome) *outcomeSet {
	s := &outcomeSet{byKey: map[string]outcome{}}
	s.add(o)
	return s
}

func (s *outcomeSet) add(o outcome) {
	if _, ok := s.byKey[o.key()]; ok {
		return
	}
	s.byKey[o.key()] = o
	s.order = append(s.order, o.key())
}

// Observe walks the rules for one flow arriving on probe.Device and returns the
// egress, or an error explaining why it cannot be proven.
//
// Only inbound rules are evaluated: a `pass in` rule with `keep state` creates
// the state the outbound leg then matches, so outbound rules do not re-select
// the path. Quick rules end the walk; otherwise the last matching rule decides.
func (s *Snapshot) Observe(probe Probe) (Result, error) {
	if s == nil || probe.Device == "" || !probe.Source.Is4() || !probe.Destination.Is4() {
		return Result{}, ErrPF
	}
	finals := &outcomeSet{byKey: map[string]outcome{}}
	// PF passes a flow that no rule matches.
	current := newSet(outcome{kind: "route"})
	open := true
	var why []string
	for i := range s.Rules {
		rule := &s.Rules[i]
		match, reasons := s.matches(rule, probe)
		if match == no {
			continue
		}
		out := rule.outcome()
		if match == yes {
			if rule.Quick {
				finals.add(out)
				open = false
				break
			}
			if rule.Action == "anchor" {
				// A quick rule inside the anchor would end the walk here.
				finals.add(out)
				open = false
				break
			}
			if out.kind == "unknown" && rule.Action == "match" {
				finals.add(out)
				continue
			}
			current = newSet(out)
			continue
		}
		if rule.Action == "anchor" || (out.kind == "unknown" && rule.Action == "match") {
			finals.add(out)
			why = append(why, fmt.Sprintf("rule %d may match (%s)", rule.Number, strings.Join(reasons, "; ")))
			continue
		}
		why = append(why, fmt.Sprintf("rule %d may match (%s)", rule.Number, strings.Join(reasons, "; ")))
		if rule.Quick {
			finals.add(out)
		} else {
			current.add(out)
		}
	}
	if open {
		for _, key := range current.order {
			finals.add(current.byKey[key])
		}
	}
	return s.resolve(finals, why, probe)
}

func (s *Snapshot) resolve(finals *outcomeSet, why []string, probe Probe) (Result, error) {
	if len(finals.order) == 1 {
		o := finals.byKey[finals.order[0]]
		switch o.kind {
		case "route-to":
			return Result{Egress: o.iface, Gateway: o.gw, Rule: o.rule, Via: "route-to"}, nil
		case "route":
			res, err := s.lookup(probe.Destination)
			if err != nil {
				return Result{}, err
			}
			res.Rule = o.rule
			return res, nil
		case "block":
			return Result{}, fmt.Errorf("%w: %s, the flow has no egress", ErrPF, o)
		default:
			return Result{}, fmt.Errorf("%w: %s", ErrPF, o)
		}
	}
	var parts []string
	for _, key := range finals.order {
		parts = append(parts, finals.byKey[key].String())
	}
	reason := "possible outcomes differ: " + strings.Join(parts, " | ")
	if len(why) > 0 {
		reason += "; " + strings.Join(why, "; ")
	}
	return Result{}, fmt.Errorf("%w: %s", ErrPF, reason)
}

// outcome is what the rule does to a flow it matches.
func (r *Rule) outcome() outcome {
	o := outcome{rule: r.Number}
	switch {
	case r.Action == "anchor":
		o.kind, o.reason = "unknown", "anchor contents are not read"
	case r.Unparsed != "":
		o.kind, o.reason = "unknown", r.Unparsed
	case r.Action == "block":
		o.kind = "block"
	case r.Action == "match":
		o.kind, o.reason = "unknown", "match rule routing is not modelled"
	case r.Route != nil && r.Route.Unmodeled != "":
		o.kind, o.reason = "unknown", r.Route.Unmodeled
	case !r.HasState:
		// Without state the outbound leg is evaluated again and may re-route.
		o.kind, o.reason = "unknown", "pass without keep state"
	case r.Route != nil:
		o.kind, o.iface, o.gw = "route-to", r.Route.Iface, r.Route.Gateway
	default:
		o.kind = "route"
	}
	return o
}

func (s *Snapshot) matches(r *Rule, probe Probe) (tri, []string) {
	if r.Skip || r.Never || r.Direction == "out" || r.Family == "inet6" {
		return no, nil
	}
	if r.Unparsed != "" {
		return maybe, []string{r.Unparsed}
	}
	var reasons []string
	result := yes
	combine := func(t tri, reason string) bool {
		if t == no {
			return false
		}
		if t == maybe {
			result = maybe
			reasons = append(reasons, reason)
		}
		return true
	}
	if r.Iface != "" {
		t, reason := s.ifaceMatch(r.Iface, probe.Device)
		if r.IfaceNeg {
			t = negate(t)
		}
		if !combine(t, reason) {
			return no, nil
		}
	}
	if t, reason := s.addrMatch(r.Src, probe.Source); !combine(t, reason) {
		return no, nil
	}
	if t, reason := s.addrMatch(r.Dst, probe.Destination); !combine(t, reason) {
		return no, nil
	}
	if len(r.Partial) > 0 {
		result = maybe
		reasons = append(reasons, "the flow class does not state "+strings.Join(r.Partial, ", "))
	}
	return result, reasons
}

func negate(t tri) tri {
	switch t {
	case yes:
		return no
	case no:
		return yes
	}
	return maybe
}

func (s *Snapshot) ifaceMatch(name, device string) (tri, string) {
	if name == device {
		return yes, ""
	}
	if dev, ok := s.Ifaces[device]; ok {
		for _, g := range dev.Groups {
			if g == name {
				return yes, ""
			}
		}
	}
	if _, ok := s.Ifaces[name]; ok {
		return no, ""
	}
	for _, iface := range s.Ifaces {
		for _, g := range iface.Groups {
			if g == name {
				return no, ""
			}
		}
	}
	return maybe, "interface " + name + " is not in the interface listing"
}

func (s *Snapshot) addrMatch(a Addr, ip netip.Addr) (tri, string) {
	result, reason := no, ""
	for _, item := range a.Items {
		t, why := s.itemMatch(item, ip)
		if t == yes {
			result, reason = yes, ""
			break
		}
		if t == maybe && result == no {
			result, reason = maybe, why
		}
	}
	if a.Neg {
		result = negate(result)
	}
	return result, reason
}

func (s *Snapshot) itemMatch(item Item, ip netip.Addr) (tri, string) {
	switch item.Kind {
	case ItemAny:
		return yes, ""
	case ItemPrefix:
		if item.V6 || !item.Prefix.Contains(ip) {
			return no, ""
		}
		return yes, ""
	case ItemTable:
		table, ok := s.Tables[item.Name]
		if !ok {
			reason := s.TableErrors[item.Name]
			if reason == "" {
				reason = "table " + item.Name + " was not read"
			}
			return maybe, reason
		}
		member, unproven := table.has(ip)
		switch {
		case unproven:
			return maybe, fmt.Sprintf("table %s holds %d of %d entries", item.Name, len(table.Prefixes)+len(table.Negated), table.Count)
		case member:
			return yes, ""
		}
		return no, ""
	case ItemSelf:
		for _, iface := range s.Ifaces {
			for _, p := range iface.Addrs {
				if p.Addr() == ip {
					return yes, ""
				}
			}
		}
		if len(s.Ifaces) == 0 {
			return maybe, "no interface listing to resolve (self)"
		}
		return no, ""
	case ItemIfAddr, ItemIfNetwork:
		iface, ok := s.Ifaces[item.Name]
		if !ok {
			return maybe, "interface " + item.Name + " is not in the interface listing"
		}
		for _, p := range iface.Addrs {
			if item.Kind == ItemIfAddr && p.Addr() == ip || item.Kind == ItemIfNetwork && p.Masked().Contains(ip) {
				return yes, ""
			}
		}
		return no, ""
	}
	return maybe, "address form " + item.Name + " is not modelled"
}

// lookup is the routing table decision for a flow no route-to rule redirected.
func (s *Snapshot) lookup(dst netip.Addr) (Result, error) {
	best := -1
	var hits []Route
	for _, route := range s.Routes {
		if !route.Dst.Contains(dst) {
			continue
		}
		switch {
		case route.Dst.Bits() > best:
			best, hits = route.Dst.Bits(), []Route{route}
		case route.Dst.Bits() == best:
			hits = append(hits, route)
		}
	}
	if len(hits) == 0 {
		return Result{}, fmt.Errorf("%w: no route for %s", ErrPF, dst)
	}
	netifs := map[string]bool{}
	for _, route := range hits {
		if strings.ContainsAny(route.Flags, "BR") {
			return Result{}, fmt.Errorf("%w: the route for %s is %s (flags %s)", ErrPF, dst, "a blackhole or reject", route.Flags)
		}
		netifs[route.Netif] = true
	}
	if len(netifs) != 1 {
		var names []string
		for n := range netifs {
			names = append(names, n)
		}
		sort.Strings(names)
		return Result{}, fmt.Errorf("%w: equal-length routes for %s leave through %v", ErrPF, dst, names)
	}
	route := hits[0]
	if isLoopback(route.Netif) {
		return Result{}, fmt.Errorf("%w: %s is a local address, not a forwarding egress", ErrPF, dst)
	}
	gw := route.Gateway
	if strings.HasPrefix(gw, "link#") {
		gw = ""
	}
	return Result{Egress: route.Netif, Gateway: gw, Via: "route"}, nil
}

func isLoopback(name string) bool {
	rest, ok := strings.CutPrefix(name, "lo")
	return ok && rest != "" && strings.Trim(rest, "0123456789") == ""
}

// ProbeLabel names the native read that proved the egress, for the report.
func ProbeLabel(res Result, source string) string {
	label := source + ":pf-rules+netstat"
	if res.Via == "route-to" {
		label = source + ":pf-route-to"
	}
	if res.Rule > 0 {
		label += fmt.Sprintf("(rule %d", res.Rule)
		if res.Gateway != "" {
			label += " gw " + res.Gateway
		}
		label += ")"
	} else if res.Gateway != "" {
		label += "(gw " + res.Gateway + ")"
	}
	return label
}
