package pf

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// Table is one PF table as read. Count is the size the source declared (-1 when
// it declared none); Complete is false when the entries held are fewer than
// that, as in an export that keeps only the first lines of a large alias.
type Table struct {
	Prefixes []netip.Prefix
	Negated  []netip.Prefix
	Count    int
	Complete bool
}

// ParseTable parses `pfctl -t NAME -T show`, or an export file with a leading
// "count=N" line.
func ParseTable(text string) *Table {
	t := &Table{Count: -1}
	lines, unparsed := 0, 0
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if rest, ok := strings.CutPrefix(line, "count="); ok {
			if n, err := strconv.Atoi(rest); err == nil {
				t.Count = n
				continue
			}
		}
		lines++
		neg := strings.HasPrefix(line, "!")
		line = strings.TrimSpace(strings.TrimPrefix(line, "!"))
		if strings.Contains(line, ":") { // IPv6 entry: never matches an IPv4 flow
			continue
		}
		prefix, err := netip.ParsePrefix(line)
		if err != nil {
			addr, aerr := netip.ParseAddr(line)
			if aerr != nil {
				unparsed++
				continue
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		if neg {
			t.Negated = append(t.Negated, prefix.Masked())
		} else {
			t.Prefixes = append(t.Prefixes, prefix.Masked())
		}
	}
	t.Complete = unparsed == 0 && (t.Count < 0 || t.Count == lines)
	return t
}

// has reports membership: the longest matching entry decides, and a negated
// entry means no match. maybe is true when truncation makes the answer unproven.
func (t *Table) has(ip netip.Addr) (member, maybe bool) {
	best, neg := -1, false
	for _, p := range t.Prefixes {
		if p.Contains(ip) && p.Bits() > best {
			best, neg = p.Bits(), false
		}
	}
	for _, p := range t.Negated {
		if p.Contains(ip) && p.Bits() >= best {
			best, neg = p.Bits(), true
		}
	}
	if t.Complete {
		return best >= 0 && !neg, false
	}
	// Truncated: a hit is a member unless a hidden negated entry overrides it,
	// which only entries we did not read could do; a miss proves nothing.
	if best >= 0 && !neg && len(t.Negated) == 0 {
		return true, false
	}
	return false, true
}

// Iface is one interface with its IPv4 networks and groups.
type Iface struct {
	Name   string
	Addrs  []netip.Prefix // address with its mask
	Groups []string
}

// ParseInterfaces parses `ifconfig -a`.
func ParseInterfaces(text string) map[string]*Iface {
	out := map[string]*Iface{}
	var cur *Iface
	for _, raw := range strings.Split(text, "\n") {
		if raw == "" {
			continue
		}
		if raw[0] != ' ' && raw[0] != '\t' {
			name, _, ok := strings.Cut(raw, ":")
			if !ok || name == "" || strings.ContainsAny(name, " \t") {
				cur = nil
				continue
			}
			cur = &Iface{Name: name}
			out[name] = cur
			continue
		}
		if cur == nil {
			continue
		}
		fields := strings.Fields(raw)
		switch {
		case len(fields) >= 2 && fields[0] == "inet":
			addr, err := netip.ParseAddr(fields[1])
			if err != nil {
				continue
			}
			bits := 32
			for j := 2; j+1 < len(fields); j++ {
				if fields[j] == "netmask" {
					if b, ok := maskBits(fields[j+1]); ok {
						bits = b
					}
				}
			}
			cur.Addrs = append(cur.Addrs, netip.PrefixFrom(addr, bits))
		case len(fields) >= 2 && fields[0] == "groups:":
			cur.Groups = append(cur.Groups, fields[1:]...)
		}
	}
	return out
}

func maskBits(s string) (int, bool) {
	var v uint64
	if hex, ok := strings.CutPrefix(s, "0x"); ok {
		n, err := strconv.ParseUint(hex, 16, 32)
		if err != nil {
			return 0, false
		}
		v = n
	} else if addr, err := netip.ParseAddr(s); err == nil && addr.Is4() {
		b := addr.As4()
		v = uint64(b[0])<<24 | uint64(b[1])<<16 | uint64(b[2])<<8 | uint64(b[3])
	} else {
		return 0, false
	}
	bits := 0
	for bit := uint64(1) << 31; bit != 0 && v&bit != 0; bit >>= 1 {
		bits++
	}
	if v<<uint(bits)&0xffffffff != 0 {
		return 0, false // not a contiguous mask
	}
	return bits, true
}

// Route is one IPv4 entry of `netstat -rn -f inet`.
type Route struct {
	Dst     netip.Prefix
	Gateway string
	Flags   string
	Netif   string
}

// ParseRoutes parses `netstat -rn -f inet`. A line in the Internet section that
// cannot be read is an error: a silently dropped route could change a lookup.
func ParseRoutes(text string) ([]Route, error) {
	var routes []Route
	in := false
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case line == "":
			continue
		case strings.HasPrefix(line, "Internet6"):
			in = false
			continue
		case strings.HasPrefix(line, "Internet"):
			in = true
			continue
		case strings.HasPrefix(line, "Routing tables"), strings.HasPrefix(line, "Destination"):
			continue
		}
		if !in {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			return nil, fmt.Errorf("%w: route line %q", ErrPF, line)
		}
		dst, err := parseRouteDest(fields[0])
		if err != nil {
			return nil, fmt.Errorf("%w: route destination %q", ErrPF, fields[0])
		}
		routes = append(routes, Route{Dst: dst, Gateway: fields[1], Flags: fields[2], Netif: fields[3]})
	}
	return routes, nil
}

func parseRouteDest(s string) (netip.Prefix, error) {
	if s == "default" {
		return netip.PrefixFrom(netip.IPv4Unspecified(), 0), nil
	}
	addrPart, bitsPart, hasBits := strings.Cut(s, "/")
	octets := strings.Split(addrPart, ".")
	if len(octets) > 4 {
		return netip.Prefix{}, ErrPF
	}
	// netstat abbreviates network destinations: 10.10.10/30
	if !hasBits && len(octets) < 4 {
		return netip.Prefix{}, ErrPF
	}
	for len(octets) < 4 {
		octets = append(octets, "0")
	}
	addr, err := netip.ParseAddr(strings.Join(octets, "."))
	if err != nil {
		return netip.Prefix{}, err
	}
	bits := 32
	if hasBits {
		if bits, err = strconv.Atoi(bitsPart); err != nil {
			return netip.Prefix{}, err
		}
	}
	prefix, err := addr.Prefix(bits)
	if err != nil {
		return netip.Prefix{}, err
	}
	return prefix, nil
}
