package compiler

import (
	"bufio"
	"bytes"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

type nativeUCISection struct {
	kind, name  string
	fields      map[string]string
	unsupported bool
}

// Parse the data-only form emitted by `uci export network`. No shell expansion,
// command substitution or config execution is performed.
func nativeUCIWords(line string) ([]string, error) {
	var words []string
	var b strings.Builder
	var quote rune
	active, escaped := false, false
	for _, r := range line {
		if escaped {
			b.WriteRune(r)
			escaped = false
			active = true
			continue
		}
		if r == '\\' && quote != '\'' {
			escaped = true
			active = true
			continue
		}
		if quote != 0 {
			if r == quote {
				quote = 0
			} else {
				b.WriteRune(r)
			}
			continue
		}
		if r == '\'' || r == '"' {
			quote = r
			active = true
			continue
		}
		if r == '#' {
			break
		}
		if r == ' ' || r == '\t' || r == '\r' {
			if active {
				words = append(words, b.String())
				b.Reset()
				active = false
			}
			continue
		}
		b.WriteRune(r)
		active = true
	}
	if quote != 0 || escaped {
		return nil, ErrNativeImport
	}
	if active {
		words = append(words, b.String())
	}
	return words, nil
}
func nativeUCISections(raw []byte) ([]nativeUCISection, error) {
	var out []nativeUCISection
	indexes := map[string]int{}
	s := bufio.NewScanner(bytes.NewReader(raw))
	s.Buffer(make([]byte, 4096), MaxNativeImportBytes)
	for s.Scan() {
		words, err := nativeUCIWords(s.Text())
		if err != nil {
			return nil, err
		}
		if len(words) == 0 {
			continue
		}
		switch words[0] {
		case "package":
			if len(words) != 2 || words[1] != "network" {
				return nil, ErrNativeImport
			}
		case "config":
			if len(words) < 2 || len(words) > 3 {
				return nil, ErrNativeImport
			}
			name := ""
			if len(words) == 3 {
				name = words[2]
			} else {
				name = "@" + words[1] + "[" + strconv.Itoa(indexes[words[1]]) + "]"
			}
			indexes[words[1]]++
			out = append(out, nativeUCISection{kind: words[1], name: name, fields: map[string]string{}})
		case "option", "list":
			if len(out) == 0 || len(words) != 3 {
				return nil, ErrNativeImport
			}
			current := &out[len(out)-1]
			if _, exists := current.fields[words[1]]; exists || words[0] == "list" {
				current.unsupported = true
			}
			current.fields[words[1]] = words[2]
		default:
			return nil, ErrNativeImport
		}
	}
	return out, s.Err()
}
func nativeOnlyFields(fields map[string]string, names ...string) bool {
	for k := range fields {
		if !slices.Contains(names, k) {
			return false
		}
	}
	return true
}
func nativeImportPrefix(text string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(text)
	if err != nil {
		a, e := netip.ParseAddr(text)
		if e != nil {
			return p, ErrNativeImport
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if !p.IsValid() || p.Addr().Is4In6() || p.Addr().Zone() != "" || p != p.Masked() {
		return netip.Prefix{}, ErrNativeImport
	}
	return p, nil
}
func importUCIPolicy(req NativeImportRequest, raw []byte) ([]NativeImportedRule, error) {
	sections, err := nativeUCISections(raw)
	if err != nil {
		return nil, err
	}
	return importUCIPolicySections(req, sections)
}

func importUCIPolicySections(req NativeImportRequest, sections []nativeUCISection) ([]NativeImportedRule, error) {
	rules := []NativeImportedRule{}
	seen := map[string]bool{}
	for _, selection := range req.Selections {
		var selected *nativeUCISection
		for i := range sections {
			if sections[i].name == selection {
				if selected != nil {
					return nil, ErrNativeImport
				}
				selected = &sections[i]
			}
		}
		if selected == nil || selected.unsupported || selected.kind != "rule" && selected.kind != "rule6" {
			return nil, ErrNativeImport
		}
		f := selected.fields
		if !nativeOnlyFields(f, "src", "dest", "lookup", "priority", "in", "disabled") || f["disabled"] != "" && f["disabled"] != "0" {
			return nil, ErrNativeImport
		}
		priority, err := strconv.ParseInt(f["priority"], 10, 32)
		if err != nil || priority <= 0 || seen[strconv.FormatInt(priority, 10)] {
			return nil, ErrNativeImport
		}
		seen[strconv.FormatInt(priority, 10)] = true
		source, err := nativeImportPrefix(f["src"])
		if err != nil {
			return nil, err
		}
		if (selected.kind == "rule6") != source.Addr().Is6() {
			return nil, ErrNativeImport
		}
		sources, err := importSubjects(req, source, f["in"])
		if err != nil {
			return nil, err
		}
		if _, err := strconv.ParseUint(f["lookup"], 10, 32); err != nil || f["lookup"] == "0" {
			return nil, ErrNativeImport
		}
		var destination netip.Prefix
		if f["dest"] != "" {
			destination, err = nativeImportPrefix(f["dest"])
			if err != nil || destination.Addr().BitLen() != source.Addr().BitLen() {
				return nil, ErrNativeImport
			}
		}
		matched := 0
		routeKind := "route" + strings.TrimPrefix(selected.kind, "rule")
		for _, route := range sections {
			if route.kind != routeKind || route.fields["table"] != f["lookup"] {
				continue
			}
			g := route.fields
			if route.unsupported || route.name == "" || !nativeOnlyFields(g, "interface", "target", "gateway", "table", "disabled") || g["disabled"] != "" && g["disabled"] != "0" {
				return nil, ErrNativeImport
			}
			prefix, err := nativeImportPrefix(g["target"])
			if err != nil || prefix.Addr().BitLen() != source.Addr().BitLen() {
				return nil, ErrNativeImport
			}
			if destination.IsValid() {
				if prefix.Contains(destination.Addr()) && prefix.Bits() <= destination.Bits() {
					prefix = destination
				} else if !destination.Contains(prefix.Addr()) {
					continue
				}
			}
			var next netip.Addr
			if g["gateway"] != "" {
				next, err = netip.ParseAddr(g["gateway"])
				if err != nil || next.BitLen() != source.Addr().BitLen() {
					return nil, ErrNativeImport
				}
			}
			egress, err := importEgress(req, g["interface"], "", "", next)
			if err != nil {
				return nil, err
			}
			rules = append(rules, NativeImportedRule{selector: selection + "/" + route.name, priority: priority, Match: nativeImportedMatch{Sources: sources, Destinations: []netip.Prefix{prefix}}, Action: nativeImportedAction{Kind: "route", Egress: egress}})
			matched++
		}
		if matched == 0 {
			return nil, ErrNativeImport
		}
	}
	slices.SortStableFunc(rules, func(a, b NativeImportedRule) int {
		if a.priority < b.priority {
			return -1
		}
		if a.priority > b.priority {
			return 1
		}
		return b.Match.Destinations[0].Bits() - a.Match.Destinations[0].Bits()
	})
	// Equal-prefix multipath or metric selection cannot be represented by this
	// import format. Do not silently choose the first route in the source file.
	for i, a := range rules {
		for _, b := range rules[i+1:] {
			if a.priority == b.priority && a.Match.Destinations[0] == b.Match.Destinations[0] {
				return nil, ErrNativeImport
			}
		}
	}
	return rules, nil
}
