// Package offline answers the egress shadow's "what does the node actually do"
// question from a read-only export bundle instead of the live kernel. It parses
// `ip rule`, `ip route show table all` and the nftables JSON ruleset the export
// scripts captured, then replays the kernel's policy-routing decision for one
// forwarded IPv4 flow.
//
// The package reproduces the observation semantics of the live probe in
// internal/egressshadow (mark chosen from the ingress device's nft rules, egress
// chosen by the kernel's rule-then-table lookup) without importing it, because
// that code is linux-only and this package must build everywhere. Where the
// input cannot prove an egress the result is an error, never a guess: the
// caller reports the class unknown exactly as the live probe does.
package offline

import (
	"errors"
	"fmt"
	"hash/fnv"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// ErrOffline reports an observation the bundle cannot prove.
var ErrOffline = errors.New("offline egress observation failed")

const (
	tableLocal   = 255
	tableMain    = 254
	tableDefault = 253
)

// Rule is one `ip rule` entry. Unsupported keeps the first selector or action
// the evaluator does not model; reaching such a rule makes the flow unprovable.
type Rule struct {
	Pref        uint32
	From, To    netip.Prefix // zero value means "all"
	Iif, Oif    string
	Mark, Mask  uint32
	HasMark     bool
	Action      string // "lookup", "unreachable", "blackhole", "prohibit"
	Table       uint32
	SuppressLen int // -1 when absent
	Unsupported string
}

// RouteKind is the kernel route type.
type RouteKind string

// Route is one route in one table.
type Route struct {
	Kind    RouteKind
	Dst     netip.Prefix
	Table   uint32
	Metric  uint32
	Devs    []string // one per nexthop
	Dead    bool
	Gateway netip.Addr
}

var tableNames = map[string]uint32{"local": tableLocal, "main": tableMain, "default": tableDefault}

func parseTable(token string) (uint32, error) {
	if n, ok := tableNames[token]; ok {
		return n, nil
	}
	n, err := strconv.ParseUint(token, 10, 32)
	if err == nil {
		return uint32(n), nil
	}
	if !validTableName(token) {
		return 0, fmt.Errorf("%w: unknown table %q", ErrOffline, token)
	}
	// A name from rt_tables: `ip rule` and `ip route` print the same name for the
	// same table, and replay only needs table identity, so the name maps to a
	// stable id above the range real numeric tables use in practice.
	h := fnv.New32a()
	_, _ = h.Write([]byte(token))
	return namedTableBase | h.Sum32()&^namedTableBase, nil
}

// namedTableBase marks ids synthesised for rt_tables names.
const namedTableBase = 1 << 31

func validTableName(token string) bool {
	if token == "" || len(token) > 64 {
		return false
	}
	for _, r := range token {
		if !(r == '_' || r == '-' || r == '.' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
			return false
		}
	}
	return true
}

// ParseRules parses `ip -4 rule show`. Lines for another family are ignored.
func ParseRules(text string) ([]Rule, error) {
	var rules []Rule
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		prefStr, rest, ok := strings.Cut(line, ":")
		if !ok {
			return nil, fmt.Errorf("%w: rule line %q", ErrOffline, line)
		}
		pref, err := strconv.ParseUint(strings.TrimSpace(prefStr), 10, 32)
		if err != nil {
			return nil, fmt.Errorf("%w: rule preference %q", ErrOffline, prefStr)
		}
		rule := Rule{Pref: uint32(pref), SuppressLen: -1}
		fields := strings.Fields(rest)
		for i := 0; i < len(fields); i++ {
			next := func() string {
				if i+1 < len(fields) {
					i++
					return fields[i]
				}
				rule.mark("truncated " + fields[i])
				return ""
			}
			switch token := fields[i]; token {
			case "from", "to":
				value := next()
				if value == "all" {
					continue
				}
				prefix, perr := parsePrefixOrAddr(value)
				if perr != nil {
					rule.mark(token + " " + value)
					continue
				}
				if token == "from" {
					rule.From = prefix
				} else {
					rule.To = prefix
				}
			case "iif":
				rule.Iif = next()
			case "oif":
				rule.Oif = next()
			case "fwmark":
				value, maskText, _ := strings.Cut(next(), "/")
				mark, merr := strconv.ParseUint(value, 0, 32)
				mask := uint64(0xffffffff)
				if maskText != "" {
					mask, merr = strconv.ParseUint(maskText, 0, 32)
				}
				if merr != nil {
					rule.mark("fwmark " + value)
					continue
				}
				rule.Mark, rule.Mask, rule.HasMark = uint32(mark), uint32(mask), true
			case "lookup":
				table, terr := parseTable(next())
				if terr != nil {
					rule.mark(terr.Error())
					continue
				}
				rule.Action, rule.Table = "lookup", table
			case "suppress_prefixlength":
				n, nerr := strconv.Atoi(next())
				if nerr != nil {
					rule.mark("suppress_prefixlength")
					continue
				}
				rule.SuppressLen = n
			case "unreachable", "blackhole", "prohibit":
				rule.Action = token
			default:
				rule.mark(token)
			}
		}
		if rule.Action == "" && rule.Unsupported == "" {
			rule.mark("no action")
		}
		rules = append(rules, rule)
	}
	sort.SliceStable(rules, func(i, j int) bool { return rules[i].Pref < rules[j].Pref })
	return rules, nil
}

func (r *Rule) mark(what string) {
	if r.Unsupported == "" {
		r.Unsupported = what
	}
}

func parsePrefixOrAddr(value string) (netip.Prefix, error) {
	if prefix, err := netip.ParsePrefix(value); err == nil {
		return prefix, nil
	}
	addr, err := netip.ParseAddr(value)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

// ParseRoutes parses `ip -4 route show table all`. Routes without a table token
// belong to the main table, as `ip` prints them.
func ParseRoutes(text string) (map[uint32][]Route, error) {
	tables := map[uint32][]Route{}
	var current *Route
	flush := func() {
		if current != nil {
			tables[current.Table] = append(tables[current.Table], *current)
			current = nil
		}
	}
	for _, raw := range strings.Split(text, "\n") {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		fields := strings.Fields(raw)
		continuation := raw[0] == ' ' || raw[0] == '\t'
		if continuation {
			if current == nil || fields[0] != "nexthop" {
				continue
			}
			dev, dead := nexthopDev(fields)
			if dev != "" && !dead {
				current.Devs = append(current.Devs, dev)
			}
			continue
		}
		flush()
		route, ok, err := parseRouteLine(fields)
		if err != nil {
			return nil, err
		}
		if ok {
			current = &route
		}
	}
	flush()
	return tables, nil
}

func nexthopDev(fields []string) (string, bool) {
	var dev string
	dead := false
	for i := 0; i < len(fields); i++ {
		switch fields[i] {
		case "dev":
			if i+1 < len(fields) {
				dev = fields[i+1]
				i++
			}
		case "dead", "linkdown":
			dead = true
		}
	}
	return dev, dead
}

var routeKinds = map[string]bool{"unicast": true, "local": true, "broadcast": true, "multicast": true,
	"blackhole": true, "unreachable": true, "prohibit": true, "throw": true, "anycast": true}

func parseRouteLine(fields []string) (Route, bool, error) {
	route := Route{Kind: "unicast", Table: tableMain}
	i := 0
	if routeKinds[fields[0]] {
		route.Kind = RouteKind(fields[0])
		i++
	}
	if i >= len(fields) {
		return route, false, nil
	}
	dst := fields[i]
	i++
	switch {
	case dst == "default":
		route.Dst = netip.MustParsePrefix("0.0.0.0/0")
	case strings.Contains(dst, ":"):
		return route, false, nil // IPv6 destination: out of scope for an IPv4 flow
	default:
		prefix, err := parsePrefixOrAddr(dst)
		if err != nil || !prefix.Addr().Is4() {
			return route, false, nil
		}
		route.Dst = prefix.Masked()
	}
	for ; i < len(fields); i++ {
		switch fields[i] {
		case "dev":
			if i+1 < len(fields) {
				route.Devs = append(route.Devs, fields[i+1])
				i++
			}
		case "via":
			if i+1 < len(fields) {
				if addr, err := netip.ParseAddr(fields[i+1]); err == nil {
					route.Gateway = addr
				}
				i++
			}
		case "table":
			if i+1 >= len(fields) {
				return route, false, fmt.Errorf("%w: route %q", ErrOffline, strings.Join(fields, " "))
			}
			table, err := parseTable(fields[i+1])
			if err != nil {
				return route, false, err
			}
			route.Table = table
			i++
		case "metric", "priority":
			if i+1 < len(fields) {
				if n, err := strconv.ParseUint(fields[i+1], 10, 32); err == nil {
					route.Metric = uint32(n)
				}
				i++
			}
		case "dead", "linkdown":
			route.Dead = true
		}
	}
	return route, true, nil
}

// lookup returns the best route for dst in one table: longest prefix, then
// lowest metric. A table without a covering route returns found=false, which
// lets the rule walk continue like the kernel does. Dead routes are skipped.
func lookup(routes []Route, dst netip.Addr, minPrefix int) (Route, bool) {
	var best Route
	found := false
	for _, route := range routes {
		if route.Dead || !route.Dst.Contains(dst) || route.Dst.Bits() < minPrefix {
			continue
		}
		if !found || route.Dst.Bits() > best.Dst.Bits() ||
			(route.Dst.Bits() == best.Dst.Bits() && route.Metric < best.Metric) {
			best, found = route, true
		}
	}
	return best, found
}
