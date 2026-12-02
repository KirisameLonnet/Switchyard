package compiler

import (
	"net/netip"
	"slices"
	"strings"
)

type nativeBIRDToken struct {
	value  string
	quoted bool
}

func nativeBIRDTokens(raw []byte) ([]nativeBIRDToken, error) {
	var out []nativeBIRDToken
	for i := 0; i < len(raw); {
		c := raw[i]
		if c == ' ' || c == '\r' || c == '\n' || c == '\t' {
			i++
			continue
		}
		if c == '#' {
			for i < len(raw) && raw[i] != '\n' {
				i++
			}
			continue
		}
		if c == '/' && i+1 < len(raw) && raw[i+1] == '*' {
			end := strings.Index(string(raw[i+2:]), "*/")
			if end < 0 {
				return nil, ErrNativeImport
			}
			i += end + 4
			continue
		}
		if strings.ContainsRune("{};", rune(c)) {
			out = append(out, nativeBIRDToken{value: string(c)})
			i++
			continue
		}
		if c == '"' {
			i++
			var b strings.Builder
			closed := false
			for i < len(raw) {
				if raw[i] == '"' {
					i++
					closed = true
					break
				}
				if raw[i] == '\\' {
					i++
					if i >= len(raw) || raw[i] != '"' && raw[i] != '\\' {
						return nil, ErrNativeImport
					}
				}
				b.WriteByte(raw[i])
				i++
			}
			if !closed {
				return nil, ErrNativeImport
			}
			out = append(out, nativeBIRDToken{value: b.String(), quoted: true})
			continue
		}
		start := i
		for i < len(raw) && !strings.ContainsRune(" \r\n\t{};\"#", rune(raw[i])) {
			i++
		}
		if start == i {
			return nil, ErrNativeImport
		}
		out = append(out, nativeBIRDToken{value: string(raw[start:i])})
		if len(out) > 65536 {
			return nil, ErrNativeImport
		}
	}
	return out, nil
}
func importBIRDPolicy(req NativeImportRequest, raw []byte) ([]NativeImportedRule, error) {
	tokens, err := nativeBIRDTokens(raw)
	if err != nil {
		return nil, err
	}
	return importBIRDPolicyTokens(req, tokens)
}

func importBIRDPolicyTokens(req NativeImportRequest, tokens []nativeBIRDToken) ([]NativeImportedRule, error) {
	wanted := map[string]bool{}
	for _, id := range req.Selections {
		wanted[id] = true
	}
	found := map[string]bool{}
	var out []NativeImportedRule
	for i := 0; i+3 < len(tokens); i++ {
		if tokens[i].quoted || tokens[i].value != "protocol" || tokens[i+1].value != "static" {
			continue
		}
		name := tokens[i+2].value
		if !wanted[name] {
			continue
		}
		if found[name] || tokens[i+3].value != "{" {
			return nil, ErrNativeImport
		}
		found[name] = true
		i += 4
		for i < len(tokens) && tokens[i].value != "}" {
			if (tokens[i].value == "ipv4" || tokens[i].value == "ipv6") && i+1 < len(tokens) && tokens[i+1].value == ";" {
				i += 2
				continue
			}
			if i+4 >= len(tokens) || tokens[i].quoted || tokens[i].value != "route" || tokens[i+2].value != "via" || tokens[i+4].value != ";" {
				return nil, ErrNativeImport
			}
			prefix, err := nativeImportPrefix(tokens[i+1].value)
			if err != nil {
				return nil, err
			}
			var next netip.Addr
			device := ""
			if tokens[i+3].quoted {
				device = tokens[i+3].value
			} else {
				next, err = netip.ParseAddr(tokens[i+3].value)
				if err != nil || next.BitLen() != prefix.Addr().BitLen() {
					return nil, ErrNativeImport
				}
			}
			egress, err := importEgress(req, "", device, "", next)
			if err != nil {
				return nil, err
			}
			zero := netip.IPv4Unspecified()
			if prefix.Addr().Is6() {
				zero = netip.IPv6Unspecified()
			}
			sources, err := importSubjects(req, netip.PrefixFrom(zero, 0), "")
			if err != nil {
				return nil, err
			}
			out = append(out, NativeImportedRule{selector: name + "/" + prefix.String(), Match: nativeImportedMatch{Sources: sources, Destinations: []netip.Prefix{prefix}}, Action: nativeImportedAction{Kind: "route", Egress: egress}})
			i += 5
		}
		if i >= len(tokens) {
			return nil, ErrNativeImport
		}
	}
	if len(found) != len(wanted) {
		return nil, ErrNativeImport
	}
	for i, a := range out {
		for _, b := range out[i+1:] {
			if a.Match.Destinations[0] == b.Match.Destinations[0] {
				return nil, ErrNativeImport
			}
		}
	}
	// First-match policy must preserve the FIB's longest-prefix decision, not
	// the declaration order of BIRD static protocols or routes.
	slices.SortStableFunc(out, func(a, b NativeImportedRule) int {
		p, q := a.Match.Destinations[0], b.Match.Destinations[0]
		if p.Bits() != q.Bits() {
			return q.Bits() - p.Bits()
		}
		return p.Addr().Compare(q.Addr())
	})
	return out, nil
}
