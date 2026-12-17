// Package pf reproduces, from read-only evidence, which egress an OPNsense
// (FreeBSD/PF) node gives a forwarded flow. The evidence is the output of
// `pfctl -sr`, `pfctl -t NAME -T show`, `netstat -rn -f inet` and `ifconfig -a`;
// the package never runs a write command and never reads configuration text.
//
// The evaluator proves an egress or says why it cannot. A rule it cannot
// evaluate (anchors, tags, pools, conditions on protocol or port that the flow
// class does not carry, truncated tables) is never skipped: when it could match,
// the flow is unknown unless every possible outcome names the same egress.
package pf

import (
	"net/netip"
	"strings"
)

// ItemKind is one element of a PF address specification.
type ItemKind int

const (
	ItemAny ItemKind = iota
	ItemPrefix
	ItemTable
	ItemSelf
	ItemIfAddr
	ItemIfNetwork
	// ItemUnknown is an address form the evaluator does not model.
	ItemUnknown
)

// Item is one address element.
type Item struct {
	Kind   ItemKind
	Prefix netip.Prefix // ItemPrefix; Is4 only, an IPv6 prefix is kept with Is6=true
	V6     bool
	Name   string // table or interface name; raw text for ItemUnknown
}

// Addr is a `from`/`to` specification: any of Items, inverted by Neg.
type Addr struct {
	Neg   bool
	Items []Item
}

// RouteTo is a parsed route-to option.
type RouteTo struct {
	Iface   string
	Gateway string // empty when only an interface was given
	// Unmodeled names why the target is not one interface and one gateway.
	Unmodeled string
}

// Rule is one line of `pfctl -sr`.
type Rule struct {
	Number int // 1-based position among the parsed rules
	Text   string
	Action string // pass, block, match, anchor, scrub, other
	// Direction is "in", "out" or "" for both.
	Direction string
	Quick     bool
	Iface     string
	IfaceNeg  bool
	Family    string // "inet", "inet6" or ""
	Src, Dst  Addr
	Route     *RouteTo
	HasState  bool
	NoState   bool
	// Partial lists conditions that restrict the rule to a subset of the flows
	// an address pair stands for (protocol, port, tag, ...). The probe carries
	// none of them, so a rule that is otherwise matched only *may* match.
	Partial []string
	// Never is set for a rule that cannot match real traffic (port 0).
	Never bool
	// Unparsed is set when the line has a token the parser does not know; the
	// rest of the line is then untrusted and the rule may match anything.
	Unparsed string
	Skip     bool
}

// ParseRules parses `pfctl -sr` output. Counter lines of `-vsr` and blank lines
// are ignored, so the verbose form is accepted too.
func ParseRules(text string) []Rule {
	var rules []Rule
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "[") || strings.HasPrefix(line, "No ALTQ") ||
			strings.HasPrefix(line, "ALTQ") {
			continue
		}
		rule := parseRule(line)
		rule.Number = len(rules) + 1
		rules = append(rules, rule)
	}
	return rules
}

// tokenize splits a rule line. Quoted strings, parenthesised groups and braces
// stay one token; a leading "!" is its own token unless it is "!=".
func tokenize(line string) []string {
	var tokens []string
	for i := 0; i < len(line); {
		c := line[i]
		switch {
		case c == ' ' || c == '\t':
			i++
		case c == '!' && i+1 < len(line) && line[i+1] != '=' && line[i+1] != ' ':
			tokens = append(tokens, "!")
			i++
		case c == '"':
			j := strings.IndexByte(line[i+1:], '"')
			if j < 0 {
				tokens = append(tokens, line[i:])
				return tokens
			}
			tokens = append(tokens, line[i:i+j+2])
			i += j + 2
		case c == '(' || c == '{':
			open, closer := c, byte(')')
			if open == '{' {
				closer = '}'
			}
			depth, j := 0, i
			for ; j < len(line); j++ {
				if line[j] == open {
					depth++
				} else if line[j] == closer {
					depth--
					if depth == 0 {
						j++
						break
					}
				}
			}
			tokens = append(tokens, line[i:j])
			i = j
		default:
			j := i
			for j < len(line) && line[j] != ' ' && line[j] != '\t' {
				j++
			}
			tokens = append(tokens, line[i:j])
			i = j
		}
	}
	return tokens
}

var poolTypes = map[string]bool{"round-robin": true, "random": true, "source-hash": true,
	"bitmask": true, "least-states": true, "sticky-address": true}

func parseRule(line string) Rule {
	r := Rule{Text: line}
	tokens := tokenize(line)
	if len(tokens) == 0 {
		r.Unparsed = "empty rule"
		return r
	}
	i := 1
	switch tokens[0] {
	case "pass", "block", "match":
		r.Action = tokens[0]
	case "anchor":
		r.Action = "anchor"
		if i < len(tokens) && strings.HasPrefix(tokens[i], "\"") {
			i++
		}
	case "scrub":
		r.Action, r.Skip = "scrub", true
		return r
	default:
		r.Action = "other"
		r.Unparsed = "unmodeled rule type " + tokens[0]
		return r
	}
	next := func() string {
		if i+1 < len(tokens) {
			i++
			return tokens[i]
		}
		return ""
	}
	for ; i < len(tokens); i++ {
		tok := tokens[i]
		switch tok {
		case "drop", "return", "return-rst", "return-icmp", "return-icmp6", "log", "allow-opts", "no-sync",
			"fragment", "all-no-op":
			// the verdict style and logging never change which egress is taken
		case "quick":
			r.Quick = true
		case "in", "out":
			r.Direction = tok
		case "inet", "inet6":
			r.Family = tok
		case "on":
			name := next()
			if name == "!" {
				r.IfaceNeg = true
				name = next()
			}
			if name == "" || strings.HasPrefix(name, "{") {
				r.Unparsed = "interface list"
				return r
			}
			r.Iface = name
		case "all":
			r.Src, r.Dst = Addr{Items: []Item{{Kind: ItemAny}}}, Addr{Items: []Item{{Kind: ItemAny}}}
		case "from", "to":
			addr, ok := parseAddr(tokens, &i)
			if !ok {
				r.Unparsed = "address specification"
				return r
			}
			if tok == "from" {
				r.Src = addr
			} else {
				r.Dst = addr
			}
			// optional port and os modifiers belong to this address
			for i+1 < len(tokens) && (tokens[i+1] == "port" || tokens[i+1] == "os") {
				i++
				kind := tokens[i]
				val := next()
				if isCompareOp(val) {
					op := val
					val = next()
					if kind == "port" && op == "=" && val == "0" {
						r.Never = true
					}
				}
				r.Partial = append(r.Partial, kind+" "+val)
			}
		case "proto":
			r.Partial = append(r.Partial, "proto "+next())
		case "icmp-type", "icmp6-type":
			r.Partial = append(r.Partial, tok+" "+next())
			if i+1 < len(tokens) && tokens[i+1] == "code" {
				i++
				next()
			}
		case "flags":
			if v := next(); v != "S/SA" && v != "any" {
				r.Partial = append(r.Partial, "flags "+v)
			}
		case "keep", "modulate", "synproxy":
			if next() != "state" {
				r.Unparsed = tok + " without state"
				return r
			}
			r.HasState = true
			if i+1 < len(tokens) && strings.HasPrefix(tokens[i+1], "(") {
				i++
			}
		case "no":
			if next() != "state" {
				r.Unparsed = "no " + tokens[i]
				return r
			}
			r.NoState = true
		case "label", "queue", "ridentifier", "prio", "max-mss", "min-ttl":
			next()
		case "tag":
			next() // sets a tag; only a later `tagged` rule can depend on it
		case "tagged", "user", "group", "received-on", "probability", "rtable", "tos":
			r.Partial = append(r.Partial, tok+" "+next())
		case "route-to", "reply-to", "dup-to":
			target := parseRouteTo(tokens, &i)
			if tok == "route-to" {
				r.Route = target
			}
		case "fastroute":
			r.Route = &RouteTo{Unmodeled: "fast-route"}
		default:
			if strings.HasPrefix(tok, "(") && i > 0 && (tokens[i-1] == "log" || tokens[i-1] == "state") {
				continue
			}
			r.Unparsed = "unmodeled token " + tok
			return r
		}
	}
	if r.Src.Items == nil {
		r.Src = Addr{Items: []Item{{Kind: ItemAny}}}
	}
	if r.Dst.Items == nil {
		r.Dst = Addr{Items: []Item{{Kind: ItemAny}}}
	}
	// `log (all)` and state options are single parenthesised tokens handled in
	// the default arm; a match rule without route-to only sets options.
	if r.Action == "match" && r.Route == nil {
		r.Skip = true
	}
	return r
}

func isCompareOp(s string) bool {
	switch s {
	case "=", "!=", "<", ">", "<=", ">=", "<>", "><":
		return true
	}
	return false
}

func parseAddr(tokens []string, i *int) (Addr, bool) {
	var a Addr
	*i++
	if *i < len(tokens) && tokens[*i] == "!" {
		a.Neg = true
		*i++
	}
	if *i >= len(tokens) {
		return a, false
	}
	tok := tokens[*i]
	switch {
	case tok == "any":
		a.Items = []Item{{Kind: ItemAny}}
	case tok == "(self)" || tok == "self":
		a.Items = []Item{{Kind: ItemSelf}}
	case strings.HasPrefix(tok, "<") && strings.HasSuffix(tok, ">") && len(tok) > 2:
		a.Items = []Item{{Kind: ItemTable, Name: tok[1 : len(tok)-1]}}
	case strings.HasPrefix(tok, "(") && strings.HasSuffix(tok, ")"):
		inner := tok[1 : len(tok)-1]
		switch {
		case strings.HasSuffix(inner, ":network") && !strings.ContainsAny(inner, " <{"):
			a.Items = []Item{{Kind: ItemIfNetwork, Name: strings.TrimSuffix(inner, ":network")}}
		case inner != "" && !strings.ContainsAny(inner, ": <{"):
			a.Items = []Item{{Kind: ItemIfAddr, Name: inner}}
		default:
			a.Items = []Item{{Kind: ItemUnknown, Name: tok}}
		}
	case strings.HasPrefix(tok, "{"):
		a.Items = []Item{{Kind: ItemUnknown, Name: "address list"}}
	default:
		if prefix, err := netip.ParsePrefix(tok); err == nil {
			a.Items = []Item{{Kind: ItemPrefix, Prefix: prefix, V6: !prefix.Addr().Is4()}}
		} else if addr, err := netip.ParseAddr(tok); err == nil {
			a.Items = []Item{{Kind: ItemPrefix, Prefix: netip.PrefixFrom(addr, addr.BitLen()), V6: !addr.Is4()}}
		} else {
			a.Items = []Item{{Kind: ItemUnknown, Name: tok}}
		}
	}
	return a, true
}

// parseRouteTo reads the token after route-to/reply-to/dup-to, plus a trailing
// pool type.
func parseRouteTo(tokens []string, i *int) *RouteTo {
	*i++
	if *i >= len(tokens) {
		return &RouteTo{Unmodeled: "missing target"}
	}
	tok := tokens[*i]
	target := &RouteTo{}
	switch {
	case strings.HasPrefix(tok, "{"):
		target.Unmodeled = "route-to pool"
	case strings.HasPrefix(tok, "("):
		fields := strings.Fields(strings.Trim(tok, "()"))
		switch len(fields) {
		case 1:
			target.Iface = fields[0]
		case 2:
			target.Iface, target.Gateway = fields[0], fields[1]
			if _, err := netip.ParseAddr(fields[1]); err != nil {
				target.Unmodeled = "route-to gateway " + fields[1] + " is not one address"
			}
		default:
			target.Unmodeled = "route-to pool"
		}
	default:
		target.Iface = tok
	}
	if *i+1 < len(tokens) && poolTypes[tokens[*i+1]] {
		*i++
	}
	return target
}
